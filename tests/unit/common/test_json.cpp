// The JSON writer behind vpnctl --format=json (SRD/docs/04-config-and-control.md §5).
#include "test_main.hpp"
#include "vpn/json.hpp"

#include <cstdint>
#include <limits>
#include <string>

using namespace vpn;

namespace
{

std::string quoted(std::string_view text)
{
	std::string out;

	json::append_string(out, text);
	return out;
}

} // namespace

TEST(plain_text_is_quoted_as_it_is)
{
	ASSERT_EQ(std::string("\"\""), quoted(""));
	ASSERT_EQ(std::string("\"tunnel.kill_switch\""), quoted("tunnel.kill_switch"));
	ASSERT_EQ(std::string("\"/etc/vpn client/a'b\""), quoted("/etc/vpn client/a'b"));
	ASSERT_EQ(std::string("\"caf\xC3\xA9 \x7F\""), quoted("caf\xC3\xA9 \x7F")); // UTF-8 and DEL stay
}

TEST(quotes_and_backslashes_are_escaped)
{
	ASSERT_EQ(std::string(R"("say \"hi\"")"), quoted(R"(say "hi")"));
	ASSERT_EQ(std::string(R"("C:\\dir\\")"), quoted(R"(C:\dir\)"));
	ASSERT_EQ(std::string(R"("\\\"")"), quoted(R"(\")"));
}

TEST(control_characters_become_u00xx)
{
	ASSERT_EQ(std::string(R"("a\u000ab\u0009c\u000d")"), quoted("a\nb\tc\r"));
	ASSERT_EQ(std::string(R"("\u0000\u0001\u001f ")"), quoted(std::string("\0\x01\x1F\x20", 4)));
}

TEST(an_object_keeps_its_order_on_one_line)
{
	json::Object inner;

	inner.string("tunnel.mtu", "1400").string("logging.file", "");

	json::Object object;

	object.string("state", "RUNNING")
	    .null("tun_ip6")
	    .number("rx_bytes", 0)
	    .number("tx_bytes", std::numeric_limits<std::uint64_t>::max())
	    .boolean("ok", true)
	    .boolean("no", false)
	    .object("settings", inner);
	ASSERT_EQ(std::string(R"({"state":"RUNNING","tun_ip6":null,"rx_bytes":0,)"
	                      R"("tx_bytes":18446744073709551615,"ok":true,"no":false,)"
	                      R"("settings":{"tunnel.mtu":"1400","logging.file":""}})"),
	          object.text());
}

TEST(an_empty_object)
{
	ASSERT_EQ(std::string("{}"), json::Object().text());
	ASSERT_EQ(std::string(R"({"settings":{}})"), json::Object().object("settings", {}).text());
}

TEST(keys_are_escaped_too)
{
	ASSERT_EQ(std::string(R"({"a\"b\u000a":"x"})"), json::Object().string("a\"b\n", "x").text());
}
