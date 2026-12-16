/**
 * @file tcp_util.hpp
 * @brief Valid TCP segments and UDP datagrams for tests and benchmarks, with checksums made by a
 *        slow reference implementation of RFC 1071.
 */
#ifndef VPN_TESTS_TCP_UTIL_HPP
#define VPN_TESTS_TCP_UTIL_HPP

#include "vpn/bytes.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace vpn::test::tcp
{

using Bytes = std::vector<std::uint8_t>;

inline constexpr std::uint8_t ACK = 0x10;
inline constexpr std::uint8_t PSH = 0x08;
inline constexpr std::uint8_t FIN = 0x01;
inline constexpr std::uint8_t SYN = 0x02;
inline constexpr std::uint8_t CWR = 0x80;
inline constexpr std::size_t IP4 = 20;
inline constexpr std::size_t IP6 = 40;
inline constexpr std::size_t TCP = 32; // with 12 bytes of options, like timestamps

/** Reference RFC 1071 sum, one big-endian 16-bit word at a time. */
inline std::uint32_t slow_sum(std::uint32_t sum, const std::uint8_t* data, std::size_t size)
{
	for (std::size_t i = 0; size > i; i += 2)
	{
		sum += (std::uint32_t{ data[i] } << 8U) | ((i + 1 < size) ? data[i + 1] : 0U);
	}
	return sum;
}

inline std::uint16_t slow_fold(std::uint32_t sum)
{
	while (0 != (sum >> 16U))
	{
		sum = (sum & 0xFFFFU) + (sum >> 16U);
	}
	return static_cast<std::uint16_t>(sum);
}

/** Pseudo-header sum of a packet's TCP or UDP part. */
inline std::uint32_t slow_pseudo(const Bytes& packet, bool ipv6, std::size_t l4_size)
{
	const std::uint32_t sum = packet[ipv6 ? 6 : 9] + static_cast<std::uint32_t>(l4_size);

	return ipv6 ? slow_sum(sum, packet.data() + 8, 32) : slow_sum(sum, packet.data() + 12, 8);
}

/** Sets the IPv4 header and TCP or UDP checksums the slow way. */
inline void slow_checksums(Bytes& packet, bool ipv6)
{
	const std::size_t ip = ipv6 ? IP6 : IP4;
	const bool udp = 17 == packet[ipv6 ? 6 : 9];
	const std::size_t field = ip + (udp ? 6 : 16);

	if (!ipv6)
	{
		packet[10] = packet[11] = 0;
		bytes::put(packet.data() + 10,
		           static_cast<std::uint16_t>(~slow_fold(slow_sum(0, packet.data(), IP4))));
	}
	packet[field] = packet[field + 1] = 0;
	const std::uint32_t sum = slow_sum(slow_pseudo(packet, ipv6, packet.size() - ip),
	                                   packet.data() + ip, packet.size() - ip);
	const auto result = static_cast<std::uint16_t>(~slow_fold(sum));
	bytes::put(packet.data() + field, (udp && 0 == result) ? std::uint16_t{ 0xFFFF } : result);
}

struct Segment
{
	bool ipv6 = false;
	std::uint32_t sequence = 1000;
	std::uint16_t id = 7;
	std::uint8_t flags = ACK;
	std::size_t payload = 1000;
	std::uint8_t fill = 0; // payload byte i is fill + i
};

/** @return A TCP segment from 10.8.0.2:40000 to 8.8.8.8:443 (or IPv6) with right checksums. */
inline Bytes segment(const Segment& s)
{
	const std::size_t ip = s.ipv6 ? IP6 : IP4;
	Bytes packet(ip + TCP + s.payload, 0);

	if (s.ipv6)
	{
		packet[0] = 0x60;
		packet[1] = 0x01; // traffic class and flow label
		bytes::put(packet.data() + 4, static_cast<std::uint16_t>(TCP + s.payload));
		packet[6] = 6;
		packet[7] = 64;
		packet[8] = 0xFD;
		packet[23] = 2;
		packet[24] = 0x26;
		packet[39] = 9;
	}
	else
	{
		packet[0] = 0x45;
		bytes::put(packet.data() + 2, static_cast<std::uint16_t>(packet.size()));
		bytes::put(packet.data() + 4, s.id);
		packet[6] = 0x40; // DF
		packet[8] = 64;
		packet[9] = 6;
		const std::array<std::uint8_t, 8> addresses{ 10, 8, 0, 2, 8, 8, 8, 8 };
		std::ranges::copy(addresses, packet.begin() + 12);
	}
	std::uint8_t* const t = packet.data() + ip;
	bytes::put(t, std::uint16_t{ 40000 });
	bytes::put(t + 2, std::uint16_t{ 443 });
	bytes::put(t + 4, s.sequence);
	bytes::put(t + 8, std::uint32_t{ 0x11223344 });
	t[12] = static_cast<std::uint8_t>((TCP / 4) << 4U);
	t[13] = s.flags;
	bytes::put(t + 14, std::uint16_t{ 501 });
	t[20] = 1; // NOP, NOP, timestamp
	t[21] = 1;
	t[22] = 8;
	t[23] = 10;
	bytes::put(t + 24, std::uint32_t{ 0xAABBCCDD });
	for (std::size_t i = 0; s.payload > i; ++i)
	{
		packet[ip + TCP + i] = static_cast<std::uint8_t>(s.fill + i);
	}
	slow_checksums(packet, s.ipv6);
	return packet;
}

} // namespace vpn::test::tcp

namespace vpn::test::udp
{

using tcp::Bytes;

inline constexpr std::size_t UDP = 8;

struct Datagram
{
	bool ipv6 = false;
	std::uint16_t id = 7;
	bool dont_fragment = true;
	std::size_t payload = 1000;
	std::uint8_t fill = 0; // payload byte i is fill + i
};

/** @return A UDP datagram from 10.8.0.2:40000 to 8.8.8.8:443 (or IPv6), right checksums. */
inline Bytes datagram(const Datagram& d)
{
	const std::size_t ip = d.ipv6 ? tcp::IP6 : tcp::IP4;
	// The IP header and the ports are those of a TCP segment.
	Bytes packet = tcp::segment({ .ipv6 = d.ipv6, .id = d.id, .payload = 0 });

	packet.resize(ip + UDP);
	packet.resize(ip + UDP + d.payload);
	if (d.ipv6)
	{
		bytes::put(packet.data() + 4, static_cast<std::uint16_t>(UDP + d.payload));
		packet[6] = 17;
	}
	else
	{
		bytes::put(packet.data() + 2, static_cast<std::uint16_t>(packet.size()));
		packet[6] = d.dont_fragment ? 0x40 : 0;
		packet[9] = 17;
	}
	bytes::put(packet.data() + ip + 4, static_cast<std::uint16_t>(UDP + d.payload));
	for (std::size_t i = 0; d.payload > i; ++i)
	{
		packet[ip + UDP + i] = static_cast<std::uint8_t>(d.fill + i);
	}
	tcp::slow_checksums(packet, d.ipv6);
	return packet;
}

} // namespace vpn::test::udp

#endif // VPN_TESTS_TCP_UTIL_HPP
