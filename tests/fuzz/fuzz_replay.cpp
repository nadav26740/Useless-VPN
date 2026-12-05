/**
 * @file fuzz_replay.cpp
 * @brief ReplayWindow against a model that remembers every counter (SRD/docs/02-protocol.md §5):
 *        a counter is new when it was never accepted and isn't REPLAY_WINDOW or more below the
 *        highest one.
 *
 * Input: steps of 3 bytes. Byte 0 picks the direction and whether the packet proves authentic;
 * bytes 1-2 are the distance from the highest counter. Bit 7 of byte 0 instead jumps far ahead.
 */
#include "fuzz_util.hpp"
#include "vpn/replay.hpp"

#include <set>

using namespace vpn;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	ReplayWindow window;
	std::set<std::uint64_t> accepted;
	std::uint64_t highest = 0;

	for (int step = 0; !input.empty() && 4096 > step; ++step)
	{
		const std::uint8_t mode = input.byte();
		const std::uint64_t distance = (std::uint64_t{ input.byte() } << 8U) | input.byte();
		std::uint64_t counter = 0;

		if (0 != (mode & 0x80U))
		{
			counter = highest + (distance << 16U); // far ahead, past the whole window
		}
		else if (0 != (mode & 1U))
		{
			counter = highest + distance;
		}
		else
		{
			counter = (distance > highest) ? distance : highest - distance;
		}
		const bool fresh = !accepted.contains(counter) &&
		                   (counter > highest || proto::REPLAY_WINDOW > highest - counter);

		FUZZ_CHECK(fresh == window.check(counter));
		if (fresh && 0 != (mode & 2U)) // the packet proved authentic
		{
			window.update(counter);
			accepted.insert(counter);
			highest = std::max(highest, counter);
		}
	}
	return 0;
}
