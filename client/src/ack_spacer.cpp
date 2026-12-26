#include "vpn/client/ack_spacer.hpp"

#include "vpn/bytes.hpp"

#include <algorithm>
#include <netinet/in.h>

namespace vpn::client
{

namespace
{

constexpr std::size_t IPV4_HEADER = 20;
constexpr std::size_t IPV6_HEADER = 40;
constexpr std::size_t TCP_HEADER = 20;
constexpr std::uint8_t FLAG_FIN = 0x01;
constexpr std::uint8_t FLAG_SYN = 0x02;
constexpr std::uint8_t FLAG_RST = 0x04;
constexpr std::uint8_t FLAG_ACK = 0x10;
constexpr std::uint8_t FLAG_URG = 0x20;
constexpr std::uint8_t OPTION_END = 0;
constexpr std::uint8_t OPTION_PADDING = 1;
constexpr std::uint8_t OPTION_TIMESTAMP = 8;

/** @return Whether TCP options are only timestamps and padding. */
bool only_timestamps(std::span<const std::uint8_t> options) noexcept
{
	while (!options.empty() && OPTION_END != options[0])
	{
		std::size_t length = 1;

		if (OPTION_PADDING != options[0])
		{
			if (OPTION_TIMESTAMP != options[0] || 2 > options.size() || 2 > options[1] ||
			    options.size() < options[1])
			{
				return false;
			}
			length = options[1];
		}
		options = options.subspan(length);
	}
	return true;
}

/** @return Whether acknowledgement number a is after b. The numbers wrap around. */
bool after(std::uint32_t a, std::uint32_t b) noexcept
{
	return 0 < static_cast<std::int32_t>(a - b);
}

} // namespace

std::optional<AckInfo> parse_ack(std::span<const std::uint8_t> packet) noexcept
{
	const unsigned version = packet.empty() ? 0U : (packet[0] >> 4U);
	std::size_t ip_header = 0;
	std::span<const std::uint8_t> addresses;

	if (4 == version && IPV4_HEADER <= packet.size())
	{
		const auto fragment = bytes::get<std::uint16_t>(packet.data() + 6);

		ip_header = (packet[0] & 0x0FU) * std::size_t{ 4 };
		if (IPPROTO_TCP != packet[9] || 0 != (fragment & 0x3FFFU) || IPV4_HEADER > ip_header ||
		    bytes::get<std::uint16_t>(packet.data() + 2) != packet.size())
		{
			return std::nullopt;
		}
		addresses = packet.subspan(12, 8);
	}
	else if (6 == version && IPV6_HEADER <= packet.size())
	{
		ip_header = IPV6_HEADER;
		if (IPPROTO_TCP != packet[6] ||
		    bytes::get<std::uint16_t>(packet.data() + 4) != packet.size() - IPV6_HEADER)
		{
			return std::nullopt;
		}
		addresses = packet.subspan(8, 32);
	}
	else
	{
		return std::nullopt;
	}
	if (packet.size() < ip_header + TCP_HEADER)
	{
		return std::nullopt;
	}
	const std::span<const std::uint8_t> tcp = packet.subspan(ip_header);
	const std::size_t tcp_header = (tcp[12] >> 4U) * std::size_t{ 4 };
	AckInfo info;

	info.flags = tcp[13];
	if (TCP_HEADER > tcp_header || tcp.size() != tcp_header || 0 == (info.flags & FLAG_ACK) ||
	    0 != (info.flags & (FLAG_FIN | FLAG_SYN | FLAG_RST | FLAG_URG)))
	{
		return std::nullopt; // a size above the header is data
	}
	info.flow[0] = static_cast<std::uint8_t>(version);
	std::ranges::copy(addresses, info.flow.begin() + 1);
	std::ranges::copy(tcp.first(4), info.flow.end() - 4);
	info.number = bytes::get<std::uint32_t>(tcp.data() + 8);
	info.plain = only_timestamps(tcp.subspan(TCP_HEADER));
	return info;
}

BufferPtr AckSpacer::push(BufferPtr packet, const AckInfo& info) noexcept
{
	if (REPLACE_FROM <= count_ && info.plain)
	{
		// Only the connection's last one: replacing an earlier one would change the order.
		for (std::size_t i = count_; 0 != i; --i)
		{
			Entry& entry = ring_[(head_ + i - 1) % CAPACITY];

			if (entry.info.flow != info.flow)
			{
				continue;
			}
			if (entry.info.plain && entry.info.flags == info.flags &&
			    after(info.number, entry.info.number))
			{
				entry.packet = std::move(packet);
				entry.info = info;
				++replaced_;
				return nullptr;
			}
			break;
		}
	}
	BufferPtr oldest = (CAPACITY == count_) ? pop() : nullptr;

	ring_[(head_ + count_) % CAPACITY] = { std::move(packet), info };
	++count_;
	return oldest;
}

std::uint64_t AckSpacer::wait_ns(std::uint64_t now_ns) const noexcept
{
	if (0 == count_)
	{
		return 0;
	}
	const std::uint64_t elapsed = now_ns - released_ns_;

	return (INTERVAL_NS <= elapsed) ? 1 : INTERVAL_NS - elapsed;
}

std::size_t AckSpacer::queued() const noexcept
{
	return count_;
}

std::uint64_t AckSpacer::replaced() const noexcept
{
	return replaced_;
}

BufferPtr AckSpacer::pop() noexcept
{
	BufferPtr packet = std::move(ring_[head_].packet);

	head_ = (head_ + 1) % CAPACITY;
	--count_;
	return packet;
}

} // namespace vpn::client
