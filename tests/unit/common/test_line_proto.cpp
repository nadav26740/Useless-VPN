#include "test_main.hpp"
#include "vpn/line_proto.hpp"

#include <algorithm>
#include <memory>

using namespace vpn;

namespace
{

void receive(line::Reader& reader, std::string_view data)
{
	const std::span<char> space = reader.space();

	ASSERT_TRUE(space.size() >= data.size());
	std::ranges::copy(data, space.begin());
	reader.commit(data.size());
}

/** A formatted line, or "(nothing)". */
std::string formatted(line::Kind kind, std::string_view text = {})
{
	return line::format(kind, text).value_or("(nothing)");
}

std::string next_line(line::Reader& reader)
{
	std::string_view text;

	ASSERT_EQ(Err::ok, reader.next(text));
	return std::string(text);
}

} // namespace

TEST(reader_returns_complete_lines)
{
	line::Reader reader;
	std::string_view text;

	ASSERT_EQ(Err::again, reader.next(text));
	receive(reader, "status\nget tun");
	ASSERT_EQ(std::string("status"), next_line(reader));
	ASSERT_EQ(Err::again, reader.next(text));
	receive(reader, "nel.mtu\r\n\nquit\n");
	ASSERT_EQ(std::string("get tunnel.mtu"), next_line(reader));
	ASSERT_EQ(std::string(), next_line(reader));
	ASSERT_EQ(std::string("quit"), next_line(reader));
	ASSERT_EQ(Err::again, reader.next(text));
}

TEST(reader_has_a_1024_byte_limit)
{
	line::Reader reader;
	std::string_view text;

	receive(reader, std::string(1023, 'a') + "\n");
	ASSERT_EQ(std::string(1023, 'a'), next_line(reader));
	receive(reader, std::string(1023, 'b'));
	ASSERT_EQ(Err::again, reader.next(text));
	receive(reader, "b"); // too long even before the line break arrives
	ASSERT_EQ(Err::protocol, reader.next(text));
	receive(reader, "\n");
	ASSERT_EQ(Err::protocol, reader.next(text));
}

TEST(reader_buffer_can_be_full)
{
	line::Reader reader;

	while (!reader.space().empty())
	{
		receive(reader, "echo 78\n");
	}
	reader.commit(1); // ignored
	for (std::size_t i = 0; 4 * line::MAX_LEN / 8 > i; ++i)
	{
		ASSERT_EQ(std::string("echo 78"), next_line(reader));
	}
	ASSERT_EQ(4 * line::MAX_LEN, reader.space().size());
}

TEST(split_fields)
{
	const std::vector<std::string_view> fields = line::split(" set  tunnel.kill_switch true ");

	ASSERT_EQ(3, fields.size());
	ASSERT_EQ(std::string("set"), fields[0]);
	ASSERT_EQ(std::string("tunnel.kill_switch"), fields[1]);
	ASSERT_EQ(std::string("true"), fields[2]);
	ASSERT_TRUE(line::split("   ").empty());
	ASSERT_TRUE(line::split("").empty());
	ASSERT_EQ(1, line::split("quit").size());
}

TEST(format_lines)
{
	using line::Kind;

	ASSERT_EQ(std::string("OK\n"), formatted(Kind::ok));
	ASSERT_EQ(std::string("OK count=2\n"), formatted(Kind::ok, "count=2"));
	ASSERT_EQ(std::string("ERR invalid out of range\n"),
	          formatted(Kind::err, "invalid out of\nrange"));
	ASSERT_EQ(std::string("ROW name=alice\n"), formatted(Kind::row, "name=alice"));
	ASSERT_EQ(std::string("EVENT state RUNNING\n"),
	          formatted(Kind::event, "state RUNNING"));
}

TEST(format_limits_the_length)
{
	using line::Kind;

	ASSERT_EQ(1024, formatted(Kind::ok, std::string(1020, 'x')).size());
	ASSERT_TRUE("(nothing)" == formatted(Kind::ok, std::string(1021, 'x')));
	ASSERT_TRUE("(nothing)" == formatted(Kind::row, std::string(2000, 'x')));
	ASSERT_EQ(1024, formatted(Kind::event, std::string(2000, 'x')).size());

	// "ERR " and 1018 letters leave one byte, so the two-byte letter is left out completely.
	const std::string text = formatted(Kind::err, std::string(1018, 'x') + "\xC3\xA9");

	ASSERT_EQ("ERR " + std::string(1018, 'x') + "\n", text);
}

TEST(kind_rest_and_count)
{
	using line::Kind;

	ASSERT_TRUE(Kind::ok == line::kind_of("OK"));
	ASSERT_TRUE(Kind::ok == line::kind_of("OK state=RUNNING"));
	ASSERT_TRUE(Kind::err == line::kind_of("ERR bad_command"));
	ASSERT_TRUE(Kind::row == line::kind_of("ROW name=a"));
	ASSERT_TRUE(Kind::event == line::kind_of("EVENT state RUNNING"));
	ASSERT_TRUE(!line::kind_of("OKAY"));
	ASSERT_TRUE(!line::kind_of(""));
	ASSERT_EQ(std::string("name=a fp=x"), line::rest_of("ROW name=a fp=x"));
	ASSERT_EQ(std::string(), line::rest_of("OK"));
	ASSERT_TRUE(12U == line::parse_count("OK count=12"));
	ASSERT_TRUE(0U == line::parse_count("OK count=0"));
	for (const char* text : { "OK count=", "OK count=3x", "OK count=-1", "OK users=3", "",
	                          "OK count=100001", "OK count=99999999999999999999999" })
	{
		ASSERT_TRUE(!line::parse_count(text));
	}
}
