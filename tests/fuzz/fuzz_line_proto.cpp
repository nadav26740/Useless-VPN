/**
 * @file fuzz_line_proto.cpp
 * @brief The control-socket line reader (SRD/docs/04-config-and-control.md §4): bytes arrive in
 *        fuzzer-chosen pieces, and every line it gives must be the bytes up to the next newline,
 *        at most MAX_LEN long, without '\n'. Each line then goes through the field helpers.
 *
 * Input: one byte that sets the piece size, then the stream.
 */
#include "fuzz_util.hpp"
#include "vpn/line_proto.hpp"

#include <algorithm>
#include <cstring>
#include <string>

using namespace vpn;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	const std::size_t piece = std::size_t{ input.byte() } * 8 + 1;
	const std::string_view stream = input.text();
	std::string expected_rest(stream); // what the reader hasn't given as lines yet
	line::Reader reader;
	std::size_t fed = 0;

	for (;;)
	{
		std::string_view text;
		const Err err = reader.next(text);

		if (Err::protocol == err)
		{
			const std::size_t newline = expected_rest.find('\n');

			// Only a line that is too long stops the reader.
			FUZZ_CHECK(std::string::npos == newline ? line::MAX_LEN <= expected_rest.size()
			                                        : line::MAX_LEN < newline + 1);
			return 0;
		}
		if (Err::ok == err)
		{
			const std::size_t newline = expected_rest.find('\n');

			FUZZ_CHECK(std::string::npos != newline);
			FUZZ_CHECK(line::MAX_LEN >= newline + 1);
			std::string_view whole(expected_rest.data(), newline);

			if (whole.ends_with('\r'))
			{
				whole.remove_suffix(1);
			}
			FUZZ_CHECK(whole == text);
			(void)line::split(text);
			(void)line::kind_of(text);
			(void)line::parse_count(text);
			expected_rest.erase(0, newline + 1);
			continue;
		}
		FUZZ_CHECK(Err::again == err);
		if (stream.size() == fed)
		{
			FUZZ_CHECK(std::string::npos == expected_rest.find('\n'));
			return 0;
		}
		const std::span<char> space = reader.space();
		const std::size_t count = std::min({ piece, space.size(), stream.size() - fed });

		FUZZ_CHECK(!space.empty());
		std::memcpy(space.data(), stream.data() + fed, count);
		reader.commit(count);
		fed += count;
	}
}
