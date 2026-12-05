/**
 * @file fuzz_framer.cpp
 * @brief TcpFramer against a simple reference parser: the stream is cut into fuzzer-chosen pieces,
 *        and the frames, and where a bad header stops the stream, must be the same.
 *
 * Input: one byte that sets the piece size, then the TLS byte stream.
 */
#include "fuzz_util.hpp"
#include "vpn/framing.hpp"

#include <vector>

using namespace vpn;

namespace
{

struct Parsed
{
	std::vector<std::pair<std::uint8_t, std::vector<std::uint8_t>>> frames;
	bool failed = false;
};

/** @brief Parses the whole stream at once, straight from SRD/docs/02-protocol.md §2. */
Parsed reference(std::span<const std::uint8_t> stream)
{
	Parsed parsed;
	std::size_t at = 0;

	// A bad length fails as soon as its two bytes are in, a bad type once its byte is.
	while (proto::TCP_PREFIX_SIZE <= stream.size() - at)
	{
		const std::size_t length = (std::size_t{ stream[at] } << 8U) | stream[at + 1];

		if (1 > length || proto::MAX_FRAME_BODY < length)
		{
			parsed.failed = true;
			return parsed;
		}
		if (FRAME_HEADER_SIZE > stream.size() - at)
		{
			return parsed; // incomplete
		}
		const std::uint8_t type = stream[at + 2];

		if (proto::FRAME_CONTROL != type && proto::FRAME_DATA != type)
		{
			parsed.failed = true;
			return parsed;
		}
		if (stream.size() - at < proto::TCP_PREFIX_SIZE + length)
		{
			return parsed; // incomplete
		}
		const auto content = stream.subspan(at + FRAME_HEADER_SIZE, length - 1);

		parsed.frames.emplace_back(type, std::vector<std::uint8_t>(content.begin(), content.end()));
		at += proto::TCP_PREFIX_SIZE + length;
	}
	return parsed;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	const std::size_t piece = std::size_t{ input.byte() } + 1;
	const std::span<const std::uint8_t> stream = input.rest();
	const Parsed expected = reference(stream);
	std::vector<std::uint8_t> copy(stream.begin(), stream.end()); // next() takes mutable input
	TcpFramer framer;
	Parsed got;

	for (std::size_t at = 0; copy.size() > at && !got.failed; at += piece)
	{
		std::span<std::uint8_t> chunk = std::span(copy).subspan(at, std::min(piece, copy.size() - at));
		Frame frame;
		Err err = Err::ok;

		while (Err::ok == (err = framer.next(chunk, frame)))
		{
			FUZZ_CHECK(MAX_FRAME_CONTENT >= frame.content.size());
			got.frames.emplace_back(frame.type,
			                        std::vector<std::uint8_t>(frame.content.begin(), frame.content.end()));
		}
		FUZZ_CHECK(Err::again == err || Err::protocol == err);
		FUZZ_CHECK(Err::protocol == err || chunk.empty());
		got.failed = Err::protocol == err;
	}
	FUZZ_CHECK(expected.failed == got.failed);
	FUZZ_CHECK(expected.frames == got.frames);
	if (got.failed)
	{
		std::span<std::uint8_t> nothing;
		Frame frame;

		FUZZ_CHECK(Err::protocol == framer.next(nothing, frame)); // it stays failed
	}
	return 0;
}
