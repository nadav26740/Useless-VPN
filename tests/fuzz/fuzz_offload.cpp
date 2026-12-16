/**
 * @file fuzz_offload.cpp
 * @brief TCP and UDP segmentation and coalescing for vpns0 with offloads (vpn/offload.hpp): the splitter
 *        parses what the kernel reads out, the coalescer parses packets that clients sent.
 *
 * Input: a virtio-net header, a 16-bit length, a super-packet of that length, then the rest as
 * packets for the coalescer, each after a 16-bit length.
 */
#include "fuzz_util.hpp"
#include "vpn/bytes.hpp"
#include "vpn/offload.hpp"

#include <array>
#include <vector>

using namespace vpn;
using namespace vpn::offload;

namespace
{

using Bytes = std::vector<std::uint8_t>;

std::size_t length(fuzz::Input& input)
{
	return (std::size_t{ input.byte() } << 8U) | input.byte();
}

/** @return The segments of a super-packet, each checked. */
std::vector<Bytes> split(const VnetHeader& header, std::span<const std::uint8_t> packet)
{
	GsoSplitter splitter;
	std::vector<Bytes> segments;
	std::array<std::uint8_t, 2048> room{};

	if (Err::ok != splitter.start(header, packet))
	{
		FUZZ_CHECK(0 == splitter.remaining());
		FUZZ_CHECK(0 == splitter.next(room));
		return segments;
	}
	for (std::size_t size = 0; 0 != (size = splitter.next(room));)
	{
		FUZZ_CHECK(size <= room.size());
		segments.emplace_back(room.begin(), room.begin() + static_cast<std::ptrdiff_t>(size));
		FUZZ_CHECK(checksums_valid(segments.back())); // the splitter makes them right
	}
	return segments;
}

/**
 * @return true when two right packets differ at most in how their checksums are written: 0x0000
 *         and 0xFFFF are both right when the sum is zero, and the splitter writes the first in IPv4
 *         and TCP headers. The IPv4 ID of a UDP datagram with DF isn't kept either.
 */
bool same_but_checksums(Bytes a, Bytes b)
{
	if (a.size() != b.size() || a.empty())
	{
		return false;
	}
	const bool ipv6 = 6 == (a[0] >> 4U);
	const std::size_t ip = ipv6 ? 40 : std::size_t{ a[0] & 0x0FU } * 4;

	for (Bytes* packet : { &a, &b })
	{
		const bool udp = 17 == (*packet)[ipv6 ? 6 : 9];

		if (!ipv6)
		{
			(*packet)[10] = (*packet)[11] = 0;
			if (udp && 0 != ((*packet)[6] & 0x40U))
			{
				(*packet)[4] = (*packet)[5] = 0;
			}
		}
		if (!udp)
		{
			(*packet)[ip + 16] = (*packet)[ip + 17] = 0;
		}
	}
	return a == b;
}

/** @brief Joins packets and checks that what is joined splits back into exactly them. */
void coalesce(const std::vector<Bytes>& packets)
{
	Coalescer coalescer;
	std::vector<Bytes> joined;

	const auto finish = [&]
	{
		const std::size_t segments = coalescer.segments();
		const std::span<const std::uint8_t> written = coalescer.finish();

		if (written.empty())
		{
			FUZZ_CHECK(joined.empty());
			return;
		}
		FUZZ_CHECK(VNET_HEADER_SIZE + MAX_SUPER_PACKET >= written.size());
		const VnetHeader header = VnetHeader::read(written.first<VNET_HEADER_SIZE>());
		const std::span<const std::uint8_t> packet = written.subspan(VNET_HEADER_SIZE);

		if (1 == segments)
		{
			FUZZ_CHECK(VnetHeader::GSO_NONE == header.gso_type);
			FUZZ_CHECK(1 == joined.size() && std::ranges::equal(joined.front(), packet));
		}
		else
		{
			const std::vector<Bytes> back = split(header, packet);

			FUZZ_CHECK(back.size() == joined.size());
			for (std::size_t i = 0; back.size() > i; ++i)
			{
				FUZZ_CHECK(same_but_checksums(back[i], joined[i]));
			}
		}
		joined.clear();
	};
	for (const Bytes& packet : packets)
	{
		if (coalescer.add(packet))
		{
			joined.push_back(packet);
			continue;
		}
		finish();
		if (coalescer.add(packet))
		{
			FUZZ_CHECK(checksums_valid(packet)); // only right packets are taken
			joined.push_back(packet);
		}
	}
	finish();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size)
{
	fuzz::Input input(data, size);
	std::array<std::uint8_t, VNET_HEADER_SIZE> raw{};

	for (std::uint8_t& byte : raw)
	{
		byte = input.byte();
	}
	const VnetHeader header = VnetHeader::read(raw);
	const std::span<const std::uint8_t> taken = input.take(length(input));
	Bytes completed(taken.begin(), taken.end());

	(void)complete_checksum(header, completed);
	// The segments of a super-packet join back into one that splits into the same segments.
	coalesce(split(header, taken));

	std::vector<Bytes> packets;
	while (!input.rest().empty())
	{
		const std::span<const std::uint8_t> packet = input.take(length(input));
		packets.emplace_back(packet.begin(), packet.end());
	}
	coalesce(packets);
	return 0;
}
