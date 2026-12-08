#include "tcp_util.hpp"
#include "test_main.hpp"
#include "vpn/bytes.hpp"
#include "vpn/offload.hpp"

#include <algorithm>
#include <array>
#include <vector>

using namespace vpn;
using namespace vpn::offload;
using namespace vpn::test::tcp;
using Bytes = std::vector<std::uint8_t>;

namespace
{

Bytes tcp(const Segment& s)
{
	return segment(s);
}

/** @return The segments a run of @p count full ones plus @p last_payload bytes makes. */
std::vector<Bytes> run(bool ipv6, std::size_t count, std::size_t last_payload, std::uint8_t last_flags)
{
	std::vector<Bytes> segments;

	for (std::size_t i = 0; count > i; ++i)
	{
		const bool last = count == i + 1;
		segments.push_back(tcp({ .ipv6 = ipv6,
		                         .sequence = static_cast<std::uint32_t>(1000 + i * 1000),
		                         .id = static_cast<std::uint16_t>(7 + i),
		                         .flags = last ? last_flags : ACK,
		                         .payload = last ? last_payload : 1000,
		                         .fill = static_cast<std::uint8_t>(i * 1000) }));
	}
	return segments;
}

/** @return The packet after the virtio-net header. */
Bytes packet_of(std::span<const std::uint8_t> written)
{
	return { written.begin() + VNET_HEADER_SIZE, written.end() };
}

VnetHeader header_of(std::span<const std::uint8_t> written)
{
	return VnetHeader::read(written.first<VNET_HEADER_SIZE>());
}

/** @return What the splitter makes of a super-packet. */
std::vector<Bytes> split(const VnetHeader& header, const Bytes& packet)
{
	GsoSplitter splitter;
	std::vector<Bytes> out;
	std::array<std::uint8_t, 2048> room{};

	ASSERT_EQ(Err::ok, splitter.start(header, packet));
	for (std::size_t size = 0; 0 != (size = splitter.next(room));)
	{
		out.emplace_back(room.begin(), room.begin() + static_cast<std::ptrdiff_t>(size));
	}
	return out;
}

} // namespace

TEST(vnet_header_round_trip)
{
	const VnetHeader header{ VnetHeader::NEEDS_CSUM, VnetHeader::GSO_TCPV6, 72, 1388, 40, 16 };
	std::array<std::uint8_t, VNET_HEADER_SIZE> raw{};

	header.write(raw);
	const VnetHeader back = VnetHeader::read(raw);
	ASSERT_EQ(header.flags, back.flags);
	ASSERT_EQ(header.gso_type, back.gso_type);
	ASSERT_EQ(header.hdr_len, back.hdr_len);
	ASSERT_EQ(header.gso_size, back.gso_size);
	ASSERT_EQ(header.csum_start, back.csum_start);
	ASSERT_EQ(header.csum_offset, back.csum_offset);
}

TEST(checksums_are_checked)
{
	for (const bool ipv6 : { false, true })
	{
		for (const std::size_t payload : { std::size_t{ 0 }, std::size_t{ 1 }, std::size_t{ 999 } })
		{
			Bytes packet = tcp({ .ipv6 = ipv6, .payload = payload });

			ASSERT_TRUE(checksums_valid(packet));
			packet.back() ^= 0x01;
			ASSERT_TRUE(0 == payload || !checksums_valid(packet));
		}
	}
	Bytes header_broken = tcp({});
	header_broken[8] = 63; // TTL, without fixing the IPv4 header checksum
	ASSERT_TRUE(!checksums_valid(header_broken));
	Bytes truncated = tcp({});
	truncated.pop_back();
	ASSERT_TRUE(!checksums_valid(truncated)); // the IPv4 length no longer matches
}

TEST(a_partial_checksum_is_completed)
{
	for (const bool ipv6 : { false, true })
	{
		const Bytes right = tcp({ .ipv6 = ipv6, .payload = 555 });
		Bytes partial = right;
		const std::size_t ip = ipv6 ? IP6 : IP4;

		// As the kernel leaves it: the field holds the pseudo-header's sum.
		bytes::put(partial.data() + ip + 16,
		           slow_fold(slow_pseudo(partial, ipv6, partial.size() - ip)));
		const VnetHeader header{ VnetHeader::NEEDS_CSUM, VnetHeader::GSO_NONE, 0, 0,
			                     static_cast<std::uint16_t>(ip), 16 };
		ASSERT_EQ(Err::ok, complete_checksum(header, partial));
		ASSERT_TRUE(right == partial);
	}
	Bytes packet = tcp({});
	const VnetHeader outside{ VnetHeader::NEEDS_CSUM, VnetHeader::GSO_NONE, 0, 0,
		                      static_cast<std::uint16_t>(packet.size() - 1), 0 };
	ASSERT_EQ(Err::invalid, complete_checksum(outside, packet));
	const VnetHeader none{};
	const Bytes before = packet;
	ASSERT_EQ(Err::ok, complete_checksum(none, packet));
	ASSERT_TRUE(before == packet);
}

TEST(a_super_packet_splits_like_the_kernel_does)
{
	for (const bool ipv6 : { false, true })
	{
		// One packet of 2500 payload bytes as TCP sends it to a TSO device, with CWR, PSH and FIN.
		Bytes super = tcp({ .ipv6 = ipv6, .flags = ACK | PSH | FIN | CWR, .payload = 2500 });
		const VnetHeader header{ VnetHeader::NEEDS_CSUM,
			                     ipv6 ? VnetHeader::GSO_TCPV6 : VnetHeader::GSO_TCPV4,
			                     static_cast<std::uint16_t>((ipv6 ? IP6 : IP4) + TCP), 1000,
			                     static_cast<std::uint16_t>(ipv6 ? IP6 : IP4), 16 };
		const std::vector<Bytes> segments = split(header, super);
		const std::vector<std::uint8_t> flags{ ACK | CWR, ACK, ACK | PSH | FIN };

		ASSERT_EQ(3U, segments.size());
		for (std::size_t i = 0; 3 > i; ++i)
		{
			Bytes expected = tcp({ .ipv6 = ipv6,
			                       .sequence = static_cast<std::uint32_t>(1000 + i * 1000),
			                       .id = static_cast<std::uint16_t>(7 + i),
			                       .flags = flags[i],
			                       .payload = (2 == i) ? 500U : 1000U,
			                       .fill = static_cast<std::uint8_t>(i * 1000) });
			ASSERT_TRUE(expected == segments[i]);
		}
	}
}

TEST(bad_super_packets_are_refused)
{
	GsoSplitter splitter;
	std::array<std::uint8_t, 2048> room{};
	const Bytes packet = tcp({ .payload = 3000 });
	const VnetHeader good{ 0, VnetHeader::GSO_TCPV4, 52, 1000, 20, 16 };

	VnetHeader zero = good;
	zero.gso_size = 0;
	ASSERT_EQ(Err::invalid, splitter.start(zero, packet));
	VnetHeader wrong_family = good;
	wrong_family.gso_type = VnetHeader::GSO_TCPV6;
	ASSERT_EQ(Err::invalid, splitter.start(wrong_family, packet));
	VnetHeader udp = good;
	udp.gso_type = 5; // UDP_L4, never asked for
	ASSERT_EQ(Err::invalid, splitter.start(udp, packet));
	ASSERT_EQ(Err::invalid, splitter.start(good, tcp({ .payload = 0 })));
	Bytes short_packet = packet;
	short_packet.resize(100);
	ASSERT_EQ(Err::invalid, splitter.start(good, short_packet));
	ASSERT_EQ(0U, splitter.next(room));

	// Room too small: nothing, and the rest is dropped.
	ASSERT_EQ(Err::ok, splitter.start(good, packet));
	ASSERT_EQ(3U, splitter.remaining());
	ASSERT_EQ(0U, splitter.next(std::span(room).first(100)));
	ASSERT_EQ(0U, splitter.remaining());
	ASSERT_EQ(0U, splitter.next(room));
}

TEST(consecutive_segments_coalesce_and_split_back)
{
	for (const bool ipv6 : { false, true })
	{
		for (const std::uint8_t last_flags : { ACK, std::uint8_t{ ACK | PSH } })
		{
			const std::vector<Bytes> segments = run(ipv6, 5, 700, last_flags);
			TcpCoalescer coalescer;

			for (const Bytes& segment : segments)
			{
				ASSERT_TRUE(coalescer.add(segment));
			}
			ASSERT_EQ(5U, coalescer.segments());
			ASSERT_TRUE(!coalescer.add(tcp({ .ipv6 = ipv6, .sequence = 5700 }))); // closed: short
			const std::span<const std::uint8_t> written = coalescer.finish();
			ASSERT_TRUE(coalescer.empty());
			const VnetHeader header = header_of(written);
			ASSERT_EQ(VnetHeader::NEEDS_CSUM, header.flags);
			ASSERT_EQ(ipv6 ? VnetHeader::GSO_TCPV6 : VnetHeader::GSO_TCPV4, header.gso_type);
			ASSERT_EQ(1000U, header.gso_size);
			ASSERT_EQ((ipv6 ? IP6 : IP4) + TCP, header.hdr_len);
			ASSERT_EQ(ipv6 ? IP6 : IP4, header.csum_start);
			ASSERT_EQ(16U, header.csum_offset);

			Bytes super = packet_of(written);
			ASSERT_EQ((ipv6 ? IP6 : IP4) + TCP + 4700, super.size());
			// The kernel segments it back into exactly what the client sent.
			ASSERT_TRUE(segments == split(header, super));
			// And when it delivers it whole, the completed checksum is right.
			ASSERT_EQ(Err::ok, complete_checksum(header, super));
			ASSERT_TRUE(checksums_valid(super));
		}
	}
}

TEST(one_segment_is_written_unchanged)
{
	TcpCoalescer coalescer;
	const Bytes segment = tcp({ .flags = ACK | PSH });

	ASSERT_TRUE(coalescer.finish().empty());
	ASSERT_TRUE(coalescer.add(segment));
	ASSERT_TRUE(!coalescer.add(tcp({ .sequence = 2000, .id = 8 }))); // PSH closed it
	const std::span<const std::uint8_t> written = coalescer.finish();
	const VnetHeader header = header_of(written);
	ASSERT_EQ(0U, header.flags);
	ASSERT_EQ(VnetHeader::GSO_NONE, header.gso_type);
	ASSERT_TRUE(segment == packet_of(written));
}

TEST(only_exact_continuations_coalesce)
{
	const Bytes head = tcp({});
	const auto refused = [&](const Bytes& next)
	{
		TcpCoalescer coalescer;

		ASSERT_TRUE(coalescer.add(head));
		return !coalescer.add(next) && 1 == coalescer.segments();
	};

	ASSERT_TRUE(!refused(tcp({ .sequence = 2000, .id = 8 }))); // the control case joins
	ASSERT_TRUE(refused(tcp({ .sequence = 2001, .id = 8 })));  // sequence gap
	ASSERT_TRUE(refused(tcp({ .sequence = 2000, .id = 9 })));  // IPv4 ID gap
	ASSERT_TRUE(refused(tcp({ .sequence = 2000, .id = 8, .payload = 1001 }))); // bigger than the first
	ASSERT_TRUE(refused(tcp({ .sequence = 2000, .id = 8, .flags = ACK | FIN })));
	ASSERT_TRUE(refused(tcp({ .ipv6 = true, .sequence = 2000 })));

	Bytes other_port = tcp({ .sequence = 2000, .id = 8 });
	other_port[IP4 + 1] ^= 1;
	slow_checksums(other_port, false);
	ASSERT_TRUE(refused(other_port));
	Bytes other_window = tcp({ .sequence = 2000, .id = 8 });
	other_window[IP4 + 15] ^= 1;
	slow_checksums(other_window, false);
	ASSERT_TRUE(refused(other_window));
	Bytes other_timestamp = tcp({ .sequence = 2000, .id = 8 });
	other_timestamp[IP4 + 27] ^= 1;
	slow_checksums(other_timestamp, false);
	ASSERT_TRUE(refused(other_timestamp));
	Bytes other_ttl = tcp({ .sequence = 2000, .id = 8 });
	other_ttl[8] = 63;
	slow_checksums(other_ttl, false);
	ASSERT_TRUE(refused(other_ttl));
}

TEST(segments_with_bad_checksums_never_coalesce)
{
	TcpCoalescer coalescer;
	Bytes bad_head = tcp({});
	Bytes bad_next = tcp({ .sequence = 2000, .id = 8 });

	bad_head[IP4 + TCP + 5] ^= 0x40;
	bad_next[IP4 + TCP + 5] ^= 0x40;
	ASSERT_TRUE(!coalescer.add(bad_head));
	ASSERT_TRUE(coalescer.empty());
	ASSERT_TRUE(coalescer.add(tcp({})));
	ASSERT_TRUE(!coalescer.add(bad_next));
	ASSERT_EQ(1U, coalescer.segments());
}

TEST(other_packets_are_never_taken)
{
	TcpCoalescer coalescer;
	Bytes udp = tcp({});

	udp[9] = 17;
	ASSERT_TRUE(!coalescer.add(udp));
	ASSERT_TRUE(!coalescer.add(tcp({ .flags = SYN })));
	ASSERT_TRUE(!coalescer.add(tcp({ .flags = ACK | CWR })));
	ASSERT_TRUE(!coalescer.add(tcp({ .payload = 0 }))); // a pure ACK
	Bytes fragment = tcp({});
	fragment[6] = 0x20; // MF
	slow_checksums(fragment, false);
	ASSERT_TRUE(!coalescer.add(fragment));
	ASSERT_TRUE(!coalescer.add(Bytes{ 0x45, 0, 0, 4 }));
	ASSERT_TRUE(!coalescer.add({}));
	ASSERT_TRUE(coalescer.empty());
}

TEST(a_super_packet_stays_under_64_kb)
{
	TcpCoalescer coalescer;
	std::size_t taken = 0;

	for (std::size_t i = 0; 100 > i; ++i)
	{
		const Bytes segment = tcp({ .sequence = static_cast<std::uint32_t>(1000 + i * 1000),
		                            .id = static_cast<std::uint16_t>(7 + i) });
		if (!coalescer.add(segment))
		{
			break;
		}
		++taken;
	}
	ASSERT_EQ((MAX_SUPER_PACKET - IP4 - TCP) / 1000, taken);
	ASSERT_TRUE(MAX_SUPER_PACKET >= coalescer.finish().size() - VNET_HEADER_SIZE);
}
