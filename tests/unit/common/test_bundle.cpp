#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/bundle.hpp"

#include <sys/stat.h>

using namespace vpn;

static const std::string END = "-----END USELESS-VPN BUNDLE v1-----\n";

static bundle::Bundle make_bundle()
{
	bundle::Bundle made;

	made.name = "alice";
	made.created = bundle::format_time(std::chrono::system_clock::from_time_t(1796057520));
	made.seed.span()[0] = 0x21;
	made.server = { "203.0.113.10", { 0x99 } };
	made.client_conf = bundle::make_client_conf("203.0.113.10", 443, 52550);
	return made;
}

/** Parses the text of make_bundle() after replacing one part of it. */
static Err parse_edited(const std::string& from, const std::string& to)
{
	std::string text;
	bundle::Bundle parsed;

	ASSERT_EQ(Err::ok, bundle::serialize(make_bundle(), text));
	const std::size_t at = text.find(from);
	ASSERT_TRUE(std::string::npos != at);
	return bundle::parse(text.replace(at, from.size(), to), parsed);
}

TEST(text_is_the_documented_format)
{
	const std::string a(42, 'A');
	std::string text;

	ASSERT_EQ(Err::ok, bundle::serialize(make_bundle(), text));
	ASSERT_EQ("-----BEGIN USELESS-VPN BUNDLE v1-----\n"
	          "name: alice\n"
	          "created: 2026-11-30T16:52:00Z\n"
	          "-----BEGIN CLIENT_KEY-----\n"
	          "IQ" + a.substr(1) + "=\n"
	          "-----END CLIENT_KEY-----\n"
	          "-----BEGIN KNOWN_HOSTS-----\n"
	          "203.0.113.10 ed25519 mQ" + a.substr(1) + "=\n"
	          "-----END KNOWN_HOSTS-----\n"
	          "-----BEGIN CLIENT_CONF-----\n"
	          "[server]\n"
	          "ip = 203.0.113.10\n"
	          "tcp_port = 443\n"
	          "udp_port = 52550\n"
	          "[tunnel]\n"
	          "udp_enabled = true\n"
	          "dns_servers =\n"
	          "kill_switch = false\n"
	          "udp_silent_drop = true\n"
	          "rekey_interval_s = 300\n"
	          "[logging]\n"
	          "level = info\n"
	          "file =\n"
	          "[paths]\n"
	          "client_key = /etc/vpnclient/client_key\n"
	          "known_hosts = /etc/vpnclient/known_hosts\n"
	          "control_socket = /run/vpnclient/control.sock\n"
	          "state_file = /var/lib/vpnclient/state\n"
	          "-----END CLIENT_CONF-----\n" + END,
	          text);
}

TEST(round_trip)
{
	const bundle::Bundle made = make_bundle();
	bundle::Bundle back;
	std::string text;

	ASSERT_EQ(Err::ok, bundle::serialize(made, text));
	ASSERT_EQ(Err::ok, bundle::parse(text, back));
	ASSERT_EQ(made.name, back.name);
	ASSERT_EQ(made.created, back.created);
	ASSERT_BYTES_EQ(made.seed.span(), back.seed.span());
	ASSERT_EQ(made.server.ip, back.server.ip);
	ASSERT_BYTES_EQ(made.server.key, back.server.key);
	ASSERT_EQ(made.client_conf, back.client_conf);
}

TEST(markers_must_be_in_order)
{
	ASSERT_EQ(Err::protocol, parse_edited("BEGIN CLIENT_KEY", "BEGIN KNOWN_HOSTS"));
	ASSERT_EQ(Err::protocol, parse_edited(END, ""));
	ASSERT_EQ(Err::protocol, parse_edited("-----BEGIN USELESS-VPN BUNDLE v1-----\n", ""));
	ASSERT_EQ(Err::protocol, parse_edited("-----END CLIENT_CONF-----\n", ""));
	ASSERT_EQ(Err::protocol, parse_edited("-----END CLIENT_CONF-----\n" + END, ""));
	ASSERT_EQ(Err::protocol, parse_edited("[server]\n", "-----X-----\n"));
	ASSERT_EQ(Err::protocol, parse_edited(END, END + "junk\n"));
	ASSERT_EQ(Err::ok, parse_edited(END, END + "\n\r\n"));
	ASSERT_EQ(Err::ok, parse_edited(END, END.substr(0, END.size() - 1)));
}

TEST(header_fields)
{
	ASSERT_EQ(Err::protocol, parse_edited("name: alice\n", "name: alice\ncolor: blue\n"));
	ASSERT_EQ(Err::protocol, parse_edited("name: alice\n", ""));
	ASSERT_EQ(Err::protocol, parse_edited("name: alice\n", "name: alice\nname: bob\n"));
	ASSERT_EQ(Err::protocol, parse_edited("name: alice\n", "name: Alice\n"));
	ASSERT_EQ(Err::protocol, parse_edited("name: alice\n", "name:alice\n"));
	ASSERT_EQ(Err::protocol, parse_edited("created: 2026-11-30T16:52:00Z\n", ""));
	ASSERT_EQ(Err::protocol, parse_edited("created: 2026-11-30T16:52:00Z\n", "created: \n"));
	ASSERT_EQ(Err::protocol, parse_edited("2026-", std::string(32, '2')));
}

TEST(bad_sections)
{
	const std::string key_begin = "-----BEGIN CLIENT_KEY-----\n";

	ASSERT_EQ(Err::protocol, parse_edited(key_begin, key_begin + "Zm9v\n"));
	ASSERT_EQ(Err::protocol, parse_edited("203.0.113.10 ed25519", "203.0.113.999 ed25519"));
	ASSERT_EQ(Err::protocol, parse_edited("203.0.113.10 ed25519", "# 203.0.113.10 ed25519"));
	ASSERT_EQ(Err::protocol, parse_edited("[server]", std::string(1, '\0')));
}

TEST(windows_line_ends_are_accepted)
{
	std::string text;
	std::string crlf;
	bundle::Bundle back;

	ASSERT_EQ(Err::ok, bundle::serialize(make_bundle(), text));
	for (const char c : text)
	{
		crlf += ('\n' == c) ? "\r\n" : std::string(1, c);
	}
	ASSERT_EQ(Err::ok, bundle::parse(crlf, back));
	ASSERT_EQ(make_bundle().client_conf, back.client_conf);
}

TEST(a_stray_cr_in_client_conf_is_refused)
{
	// Found by fuzz_keys: the bundle wouldn't read back the same after writing it again.
	ASSERT_EQ(Err::protocol, parse_edited("[tunnel]\n", "[tunnel]\r\r\n"));
	ASSERT_EQ(Err::protocol, parse_edited("[tunnel]\n", "[tun\rnel]\n"));
	ASSERT_EQ(Err::ok, parse_edited("[tunnel]\n", "[tunnel]\r\n"));
}

TEST(largest_file_without_a_newline)
{
	// The C parser wrote one byte past its line buffer here.
	const test::TempDir dir;
	const std::string text(65536, 'x');
	bundle::Bundle parsed;

	ASSERT_EQ(Err::protocol, bundle::parse(text, parsed));
	test::write_text(dir.file("x.bundle"), text);
	ASSERT_EQ(Err::protocol, bundle::load(dir.file("x.bundle"), parsed));
	test::write_text(dir.file("x.bundle"), text + "x");
	ASSERT_EQ(Err::io, bundle::load(dir.file("x.bundle"), parsed));
}

TEST(every_truncated_text_is_refused)
{
	std::string text;
	bundle::Bundle parsed;

	ASSERT_EQ(Err::ok, bundle::serialize(make_bundle(), text));
	for (std::size_t size = 0; text.size() - 1 > size; ++size)
	{
		ASSERT_EQ(Err::protocol, bundle::parse(text.substr(0, size), parsed));
	}
	ASSERT_TRUE(parsed.name.empty());
}

TEST(serialize_refuses_bad_fields)
{
	std::string text = "unchanged";
	bundle::Bundle made = make_bundle();

	made.name = "bad name";
	ASSERT_EQ(Err::invalid, bundle::serialize(made, text));
	made = make_bundle();
	made.created = "now\nname: bob";
	ASSERT_EQ(Err::invalid, bundle::serialize(made, text));
	made = make_bundle();
	made.server.ip = "host";
	ASSERT_EQ(Err::invalid, bundle::serialize(made, text));
	made = make_bundle();
	made.client_conf = "[server]\n-----END CLIENT_CONF-----\n" + END;
	ASSERT_EQ(Err::invalid, bundle::serialize(made, text));
	made = make_bundle();
	made.client_conf = std::string(bundle::MAX_SIZE, '\n');
	ASSERT_EQ(Err::invalid, bundle::serialize(made, text));
	ASSERT_EQ(std::string("unchanged"), text);
}

TEST(names)
{
	ASSERT_TRUE(bundle::valid_name("a_b-9"));
	ASSERT_TRUE(bundle::valid_name(std::string(32, 'a')));
	for (const std::string& bad : { std::string(), std::string(33, 'a'), std::string("Alice"),
	                                std::string("a.b"), std::string("../a"), std::string("a\n") })
	{
		ASSERT_TRUE(!bundle::valid_name(bad));
	}
}

TEST(save_is_0600_and_loads)
{
	const test::TempDir dir;
	const std::string path = dir.file("alice.bundle");
	bundle::Bundle made = make_bundle();
	bundle::Bundle back;
	struct stat info = {};

	ASSERT_EQ(Err::ok, bundle::save(path, made));
	ASSERT_EQ(0, ::stat(path.c_str(), &info));
	ASSERT_EQ(0600, info.st_mode & 07777U);
	ASSERT_EQ(Err::ok, bundle::load(path, back));
	ASSERT_BYTES_EQ(made.seed.span(), back.seed.span());
	ASSERT_EQ(Err::io, bundle::load(dir.file("missing"), back));
	ASSERT_EQ(Err::io, bundle::save(dir.file("no/x.bundle"), made));
	std::filesystem::create_symlink("target", dir.file("link"));
	ASSERT_EQ(Err::invalid, bundle::save(dir.file("link"), made));
	made.name.clear();
	ASSERT_EQ(Err::invalid, bundle::save(path, made));
}
