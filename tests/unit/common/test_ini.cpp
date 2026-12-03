#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/ini.hpp"

#include <sys/stat.h>

using namespace vpn;

namespace
{

constexpr std::string_view SAMPLE = "; vpn-client configuration\n"
                                    "[server]\n"
                                    "ip = 203.0.113.10\n"
                                    "tcp_port = 443\n"
                                    "\n"
                                    "[tunnel]\n"
                                    "udp_enabled = true\n"
                                    "dns_servers =                   ; comma separated IPv4 list\n"
                                    "rekey_interval_s = 300            ; client-only\n"
                                    "\n"
                                    "# hash comment\n"
                                    "[logging]\n"
                                    "level = info                    ; error | warn | info | debug\n"
                                    "file =\n";

ini::Document parse(std::string_view text)
{
	ini::Document doc;

	ASSERT_EQ(Err::ok, doc.parse(text));
	return doc;
}

/** @brief The value, or "(missing)". */
std::string get(const ini::Document& doc, std::string_view section, std::string_view key)
{
	return doc.get(section, key).value_or("(missing)");
}

/** @brief Line number of the error in a bad text. */
std::size_t error_line(std::string_view text)
{
	ini::Document doc = parse("[old]\nx = 1\n");
	std::size_t line = 0;

	ASSERT_EQ(Err::protocol, doc.parse(text, &line));
	ASSERT_EQ("1", get(doc, "old", "x"));
	return line;
}

} // namespace

TEST(values_and_unchanged_text)
{
	const ini::Document doc = parse(SAMPLE);

	ASSERT_EQ("203.0.113.10", get(doc, "server", "ip"));
	ASSERT_EQ("", get(doc, "tunnel", "dns_servers"));
	ASSERT_EQ("300", get(doc, "tunnel", "rekey_interval_s"));
	ASSERT_EQ("info", get(doc, "logging", "level"));
	ASSERT_EQ("", get(doc, "logging", "file"));
	ASSERT_EQ("(missing)", get(doc, "logging", "missing"));
	ASSERT_EQ("(missing)", get(doc, "nope", "ip"));
	ASSERT_EQ("(missing)", get(doc, "server", ""));
	ASSERT_EQ(SAMPLE, doc.text());
}

TEST(blanks_and_comments)
{
	const ini::Document doc = parse("[ a ] ; note\n  k1   =   v 1  \t\nk2=x;y\nk3 = x ;y\nk4 = x#y\n"
	                                "k5 = x\t#y\nk6 = ;only comment\nk7 =;c\nk8 = a=b\n");

	ASSERT_EQ("v 1", get(doc, "a", "k1"));
	ASSERT_EQ("x;y", get(doc, "a", "k2"));
	ASSERT_EQ("x", get(doc, "a", "k3"));
	ASSERT_EQ("x#y", get(doc, "a", "k4"));
	ASSERT_EQ("x", get(doc, "a", "k5"));
	ASSERT_EQ("", get(doc, "a", "k6"));
	ASSERT_EQ(";c", get(doc, "a", "k7"));
	ASSERT_EQ("a=b", get(doc, "a", "k8"));
}

TEST(booleans)
{
	for (const std::string_view text : { "true", "on", "1" })
	{
		ASSERT_TRUE(true == ini::parse_bool(text));
	}
	for (const std::string_view text : { "false", "off", "0" })
	{
		ASSERT_TRUE(false == ini::parse_bool(text));
	}
	for (const std::string_view text : { "yes", "TRUE", "" })
	{
		ASSERT_TRUE(!ini::parse_bool(text).has_value());
	}
}

TEST(errors_leave_the_document_unchanged)
{
	using namespace std::string_view_literals;

	ASSERT_EQ(5, error_line("[a]\nx = 1\n\ny = 2\nx = 3\n"));
	ASSERT_EQ(4, error_line("[a]\nx = 1\n[b]\n[a]\n"));
	ASSERT_EQ(1, error_line("x = 1\n[a]\n"));
	ASSERT_EQ(2, error_line("[a]\njust words\n"));
	ASSERT_EQ(2, error_line("[a]\n[b\n"));
	ASSERT_EQ(1, error_line("[a] junk\n"));
	ASSERT_EQ(1, error_line("[]\n"));
	ASSERT_EQ(2, error_line("[a]\nbad key = 1\n"));
	ASSERT_EQ(2, error_line("[a]\n= 1\n"));
	ASSERT_EQ(2, error_line("[a]\nx = 1\0 2\n"sv));
	ASSERT_EQ("2", get(parse("[a]\nx = 1\n[b]\nx = 2\n"), "b", "x"));
}

TEST(entries_in_file_order)
{
	const std::vector<ini::Entry> entries = parse("; c\n[b]\nx = 1\n\n[a]\ny =\n").entries();

	ASSERT_EQ(2, entries.size());
	ASSERT_EQ("b", entries[0].section);
	ASSERT_EQ("x", entries[0].key);
	ASSERT_EQ("1", entries[0].value);
	ASSERT_EQ(3, entries[0].line);
	ASSERT_EQ("a", entries[1].section);
	ASSERT_EQ("", entries[1].value);
	ASSERT_EQ(6, entries[1].line);
}

TEST(set_keeps_every_other_byte)
{
	ini::Document doc = parse(SAMPLE);

	ASSERT_EQ(Err::ok, doc.set("tunnel", "udp_enabled", "false"));
	ASSERT_EQ(Err::ok, doc.set("tunnel", "dns_servers", "1.1.1.1,9.9.9.9"));
	ASSERT_EQ(Err::ok, doc.set("tunnel", "rekey_interval_s", "60"));
	ASSERT_EQ(Err::ok, doc.set("logging", "level", "debug"));
	ASSERT_EQ(Err::ok, doc.set("logging", "file", "/var/log/vpn.log"));
	ASSERT_EQ("; vpn-client configuration\n"
	          "[server]\n"
	          "ip = 203.0.113.10\n"
	          "tcp_port = 443\n"
	          "\n"
	          "[tunnel]\n"
	          "udp_enabled = false\n"
	          "dns_servers = 1.1.1.1,9.9.9.9                  ; comma separated IPv4 list\n"
	          "rekey_interval_s = 60            ; client-only\n"
	          "\n"
	          "# hash comment\n"
	          "[logging]\n"
	          "level = debug                    ; error | warn | info | debug\n"
	          "file = /var/log/vpn.log\n",
	          doc.text());
	ASSERT_EQ("debug", get(doc, "logging", "level"));

	ASSERT_EQ(Err::ok, doc.set("tunnel", "dns_servers", ""));
	ASSERT_EQ("", get(parse(doc.text()), "tunnel", "dns_servers"));
	ASSERT_EQ(Err::ok, doc.set("tunnel", "dns_servers", "8.8.8.8"));
	ASSERT_EQ("8.8.8.8", get(parse(doc.text()), "tunnel", "dns_servers"));
}

TEST(set_never_glues_a_value_to_a_comment)
{
	ini::Document doc = parse("[a]\nk=v\nm = ; note\nn=\r\n");

	ASSERT_EQ(Err::ok, doc.set("a", "k", "w"));
	ASSERT_EQ(Err::ok, doc.set("a", "m", "v"));
	ASSERT_EQ(Err::ok, doc.set("a", "n", "1"));
	ASSERT_EQ("[a]\nk=w\nm = v ; note\nn= 1\r\n", doc.text());
	ASSERT_EQ("v", get(doc, "a", "m"));
}

TEST(set_adds_missing_keys_and_sections)
{
	ini::Document doc = parse("[server]\nip = 1.2.3.4\n\n[tunnel]\nkill_switch = false");
	ini::Document empty;

	ASSERT_EQ(Err::ok, doc.set("server", "tcp_port", "443"));
	ASSERT_EQ("[server]\nip = 1.2.3.4\ntcp_port = 443\n\n[tunnel]\nkill_switch = false", doc.text());
	ASSERT_EQ(Err::ok, doc.set("paths", "state_file", "/tmp/s"));
	ASSERT_EQ("[server]\nip = 1.2.3.4\ntcp_port = 443\n\n[tunnel]\nkill_switch = false\n\n"
	          "[paths]\nstate_file = /tmp/s\n",
	          doc.text());
	ASSERT_EQ("/tmp/s", get(doc, "paths", "state_file"));

	ASSERT_EQ(Err::ok, empty.set("a", "x", "1"));
	ASSERT_EQ(Err::ok, empty.set("a", "y", "2"));
	ASSERT_EQ("[a]\nx = 1\ny = 2\n", empty.text());

	ini::Document unfinished = parse("[a]\nx = 1");
	ASSERT_EQ(Err::ok, unfinished.set("a", "y", "2"));
	ASSERT_EQ("[a]\nx = 1\ny = 2\n", unfinished.text());
}

TEST(set_rejects_what_would_not_read_back)
{
	ini::Document doc = parse("[a]\nx = 1\n");

	for (const std::string_view value : { "two\nlines", "a\rb", " lead", "trail ", "v ;c", ";c" })
	{
		ASSERT_EQ(Err::invalid, doc.set("a", "x", value));
	}
	ASSERT_EQ(Err::invalid, doc.set("a", "x", std::string(1, '\0')));
	ASSERT_EQ(Err::invalid, doc.set("a", "bad key", "v"));
	ASSERT_EQ(Err::invalid, doc.set("a]", "k", "v"));
	ASSERT_EQ(Err::invalid, doc.set("a", "", "v"));
	ASSERT_EQ("[a]\nx = 1\n", doc.text());
}

TEST(line_endings_are_kept)
{
	ini::Document doc = parse("[a]\r\nx = 1\r\ny = 2");

	ASSERT_EQ("1", get(doc, "a", "x"));
	ASSERT_EQ(Err::ok, doc.set("a", "x", "5"));
	ASSERT_EQ(Err::ok, doc.set("a", "y", "3"));
	ASSERT_EQ("[a]\r\nx = 5\r\ny = 3", doc.text());
}

TEST(save_and_load)
{
	const test::TempDir dir;
	const std::string path = dir.file("client.conf");
	ini::Document doc;
	struct stat info = {};
	std::size_t line = 9;

	test::write_text(path, SAMPLE, 0600);
	ASSERT_EQ(Err::ok, doc.load(path));
	ASSERT_EQ(Err::ok, doc.set("server", "tcp_port", "4443"));
	ASSERT_EQ(Err::ok, doc.save(path));
	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	ASSERT_EQ(0600U, info.st_mode & 0777U);
	ASSERT_EQ(doc.text(), test::read_text(path));

	ASSERT_EQ(Err::ok, doc.save(dir.file("new.conf")));
	ASSERT_EQ(0, ::stat(dir.file("new.conf").c_str(), &info));
	ASSERT_EQ(0644U, info.st_mode & 0777U);

	ASSERT_EQ(Err::io, doc.load(dir.file("missing"), &line));
	ASSERT_EQ(0, line);
	ASSERT_EQ("4443", get(doc, "server", "tcp_port"));
}
