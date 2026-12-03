#include "test_main.hpp"
#include "vpn/framing.hpp"

#include <algorithm>

using namespace vpn;

namespace
{

using Bytes = std::vector<std::uint8_t>;

struct Received
{
	std::uint8_t type;
	Bytes content;
};

void add_frame(Bytes& wire, std::uint8_t type, std::size_t size, std::uint8_t fill)
{
	wire.push_back(static_cast<std::uint8_t>((size + 1) >> 8));
	wire.push_back(static_cast<std::uint8_t>(size + 1));
	wire.push_back(type);
	wire.insert(wire.end(), size, fill);
}

/** @brief Feeds one read to the framer and collects its frames. */
Err feed(TcpFramer& framer, std::span<std::uint8_t> input, std::vector<Received>& out)
{
	Frame frame;
	Err err = Err::ok;

	while (Err::ok == (err = framer.next(input, frame)))
	{
		out.push_back({ frame.type, Bytes(frame.content.begin(), frame.content.end()) });
	}
	return err;
}

/** @brief Three frames, read in pieces of the given size, must come out unchanged. */
void check_split(std::size_t piece)
{
	TcpFramer framer;
	Bytes wire;
	std::vector<Received> got;

	add_frame(wire, proto::FRAME_DATA, 300, 0x30);
	add_frame(wire, proto::FRAME_CONTROL, 0, 0);
	add_frame(wire, proto::FRAME_DATA, MAX_FRAME_CONTENT, 0x50);
	add_frame(wire, proto::FRAME_CONTROL, 1, 0x60);
	for (std::size_t at = 0; wire.size() > at; at += piece)
	{
		const auto rest = std::span(wire).subspan(at);

		ASSERT_EQ(Err::again, feed(framer, rest.first(std::min(piece, rest.size())), got));
	}
	ASSERT_EQ(4, got.size());
	ASSERT_EQ(proto::FRAME_DATA, got[0].type);
	ASSERT_BYTES_EQ(Bytes(300, 0x30), got[0].content);
	ASSERT_EQ(proto::FRAME_CONTROL, got[1].type);
	ASSERT_TRUE(got[1].content.empty());
	ASSERT_BYTES_EQ(Bytes(MAX_FRAME_CONTENT, 0x50), got[2].content);
	ASSERT_EQ(proto::FRAME_CONTROL, got[3].type);
	ASSERT_BYTES_EQ(Bytes(1, 0x60), got[3].content);
}

/** @brief A bad header must fail in one read and byte by byte, and the framer must stay failed. */
void check_rejected(Bytes bad)
{
	TcpFramer whole;
	TcpFramer split;
	std::vector<Received> got;
	Bytes good;

	add_frame(good, proto::FRAME_DATA, 5, 1);
	ASSERT_EQ(Err::protocol, feed(whole, bad, got));
	ASSERT_EQ(Err::protocol, feed(whole, good, got));
	ASSERT_EQ(Err::protocol, feed(whole, {}, got));
	for (std::size_t i = 0; bad.size() - 1 > i; ++i)
	{
		ASSERT_EQ(Err::again, feed(split, std::span(bad).subspan(i, 1), got));
	}
	ASSERT_EQ(Err::protocol, feed(split, std::span(bad).last(1), got));
	ASSERT_TRUE(got.empty());
}

} // namespace

TEST(frames_split_at_any_size)
{
	for (const std::size_t piece : { 1U, 2U, 3U, 7U, 299U, 303U, 304U, 1000U, 4098U, 100000U })
	{
		check_split(piece);
	}
}

TEST(whole_frames_are_not_copied)
{
	TcpFramer framer;
	Bytes wire;
	Frame frame;

	add_frame(wire, proto::FRAME_DATA, 5, 1);
	std::span<std::uint8_t> input(wire);

	ASSERT_EQ(Err::ok, framer.next(input, frame));
	ASSERT_TRUE(wire.data() + FRAME_HEADER_SIZE == frame.content.data());
	ASSERT_TRUE(input.empty());
}

TEST(bad_lengths_and_types_are_rejected)
{
	check_rejected({ 0x00, 0x00 });
	check_rejected({ 0x10, 0x01 }); // 4097
	check_rejected({ 0xFF, 0xFF });
	check_rejected({ 0x00, 0x05, 0x02 });
	check_rejected({ 0x00, 0x01, 0xFF });
}

TEST(frame_header_round_trip)
{
	PacketBuffer buffer;
	TcpFramer framer;
	std::vector<Received> got;

	std::ranges::fill(std::span(buffer.append(300), 300), std::uint8_t{ 7 });
	ASSERT_EQ(Err::ok, push_frame_header(buffer, proto::FRAME_DATA));
	ASSERT_BYTES_EQ((Bytes{ 0x01, 0x2D, 0x01, 7 }), buffer.data().first(4));
	ASSERT_EQ(Err::again, feed(framer, buffer.data(), got));
	ASSERT_EQ(1, got.size());
	ASSERT_BYTES_EQ(Bytes(300, 7), got[0].content);
}

TEST(frame_header_limits)
{
	PacketBuffer small(64, FRAME_HEADER_SIZE - 1);
	PacketBuffer large(5000, 16);

	ASSERT_EQ(Err::invalid, push_frame_header(small, proto::FRAME_DATA));
	ASSERT_EQ(Err::invalid, push_frame_header(large, 2));
	ASSERT_TRUE(nullptr != large.append(MAX_FRAME_CONTENT + 1));
	ASSERT_EQ(Err::invalid, push_frame_header(large, proto::FRAME_DATA));
	ASSERT_EQ(MAX_FRAME_CONTENT + 1, large.data().size());
	ASSERT_TRUE(large.trim(1, 0));
	ASSERT_EQ(Err::ok, push_frame_header(large, proto::FRAME_DATA));
	ASSERT_BYTES_EQ((Bytes{ 0x10, 0x00, 0x01 }), large.data().first(3));
}

TEST(session_id_round_trip)
{
	PacketBuffer buffer(64, 4);
	std::uint32_t id = 0;

	ASSERT_TRUE(nullptr != buffer.append(26));
	ASSERT_EQ(Err::ok, push_session_id(buffer, 0xDEADBE07U));
	ASSERT_EQ(Err::invalid, push_session_id(buffer, 1));
	ASSERT_BYTES_EQ((Bytes{ 0xDE, 0xAD, 0xBE, 0x07 }), buffer.data().first(4));
	ASSERT_EQ(Err::ok, pull_session_id(buffer, id));
	ASSERT_EQ(0xDEADBE07U, id);
	ASSERT_EQ(26, buffer.data().size());
	ASSERT_TRUE(buffer.trim(23, 0));
	ASSERT_EQ(Err::protocol, pull_session_id(buffer, id));
}
