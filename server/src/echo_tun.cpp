#include "vpn/server/echo_tun.hpp"

#include <algorithm>
#include <sys/socket.h>
#include <unistd.h>

namespace vpn::server
{

namespace
{

constexpr std::size_t IP4_HEADER_MIN = 20;
constexpr std::size_t IP6_HEADER = 40;
constexpr std::size_t ICMP_HEADER = 8;
constexpr std::uint8_t PROTO_ICMP = 1;
constexpr std::uint8_t PROTO_ICMP6 = 58;
constexpr std::uint8_t ECHO_REQUEST = 8;
constexpr std::uint8_t ECHO_REPLY = 0;
constexpr std::uint8_t ECHO6_REQUEST = 128;
constexpr std::uint8_t ECHO6_REPLY = 129;
constexpr std::size_t BURST = 64;

/** @brief Adds 16-bit big-endian words to a one's-complement sum. */
std::uint32_t add_words(std::uint32_t sum, std::span<const std::uint8_t> bytes) noexcept
{
	std::size_t i = 0;

	for (; i + 1 < bytes.size(); i += 2)
	{
		sum += static_cast<std::uint32_t>((bytes[i] << 8U) | bytes[i + 1]);
	}
	if (i < bytes.size())
	{
		sum += static_cast<std::uint32_t>(bytes[i] << 8U);
	}
	return sum;
}

/** @brief Folds a sum into the 16-bit internet checksum (RFC 1071). */
std::uint16_t fold(std::uint32_t sum) noexcept
{
	while (0 != (sum >> 16U))
	{
		sum = (sum & 0xFFFFU) + (sum >> 16U);
	}
	return static_cast<std::uint16_t>(~sum & 0xFFFFU);
}

void put_checksum(std::uint8_t* at, std::uint16_t checksum) noexcept
{
	at[0] = static_cast<std::uint8_t>(checksum >> 8U);
	at[1] = static_cast<std::uint8_t>(checksum & 0xFFU);
}

bool reply4(std::span<std::uint8_t> packet, const TunConfig::Ip4& server) noexcept
{
	const std::size_t header = std::size_t{ packet[0] & 0x0FU } * 4;

	if (IP4_HEADER_MIN > header || packet.size() < header + ICMP_HEADER ||
	    PROTO_ICMP != packet[9] || !std::ranges::equal(packet.subspan(16, 4), server))
	{
		return false;
	}
	const std::size_t total = (std::size_t{ packet[2] } << 8U) | packet[3];
	if (total < header + ICMP_HEADER || total > packet.size())
	{
		return false;
	}
	const std::span<std::uint8_t> icmp = packet.subspan(header, total - header);
	if (ECHO_REQUEST != icmp[0] || 0 != icmp[1])
	{
		return false;
	}
	// Swapping the addresses keeps the IPv4 header checksum right.
	std::swap_ranges(packet.begin() + 12, packet.begin() + 16, packet.begin() + 16);
	icmp[0] = ECHO_REPLY;
	put_checksum(&icmp[2], 0);
	put_checksum(&icmp[2], fold(add_words(0, icmp)));
	return true;
}

bool reply6(std::span<std::uint8_t> packet, const std::array<std::uint8_t, 16>& server) noexcept
{
	if (packet.size() < IP6_HEADER + ICMP_HEADER || PROTO_ICMP6 != packet[6] ||
	    !std::ranges::equal(packet.subspan(24, 16), server))
	{
		return false;
	}
	const std::size_t length = (std::size_t{ packet[4] } << 8U) | packet[5];
	if (length < ICMP_HEADER || IP6_HEADER + length > packet.size())
	{
		return false;
	}
	const std::span<std::uint8_t> icmp = packet.subspan(IP6_HEADER, length);
	if (ECHO6_REQUEST != icmp[0] || 0 != icmp[1])
	{
		return false;
	}
	std::swap_ranges(packet.begin() + 8, packet.begin() + 24, packet.begin() + 24);
	icmp[0] = ECHO6_REPLY;
	put_checksum(&icmp[2], 0);
	// Pseudo-header: both addresses, the upper-layer length and the next header.
	std::uint32_t sum = add_words(0, packet.subspan(8, 32));
	sum += static_cast<std::uint32_t>(length >> 16U) + static_cast<std::uint32_t>(length & 0xFFFFU);
	sum += PROTO_ICMP6;
	put_checksum(&icmp[2], fold(add_words(sum, icmp)));
	return true;
}

} // namespace

bool make_echo_reply(std::span<std::uint8_t> packet, const TunConfig::Ip4& server,
                     const std::optional<std::array<std::uint8_t, 16>>& server6) noexcept
{
	if (packet.empty())
	{
		return false;
	}
	switch (packet[0] >> 4U)
	{
	case 4:
		return reply4(packet, server);
	case 6:
		return server6.has_value() && reply6(packet, *server6);
	default:
		return false;
	}
}

EchoTun::EchoTun(const TunConfig::Ip4& server,
                 const std::optional<std::array<std::uint8_t, 16>>& server6)
    : server_(server), server6_(server6)
{
}

Err EchoTun::start(loop::EventLoop& loop)
{
	std::array<int, 2> ends{};

	// SOCK_SEQPACKET keeps packet boundaries, like a TUN queue.
	if (0 != ::socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0, ends.data()))
	{
		return Err::io;
	}
	worker_end_.reset(ends[0]);
	own_end_.reset(ends[1]);
	poll_ = loop::make_handle<uv_poll_t>([&](uv_poll_t* poll)
	                                     { return uv_poll_init(loop.get(), poll, own_end_.get()); });
	if (nullptr == poll_)
	{
		return Err::io;
	}
	poll_->data = this;
	if (0 != uv_poll_start(poll_.get(), UV_READABLE,
	                       [](uv_poll_t* poll, int status, int /*events*/) noexcept
	                       {
		                       if (0 == status)
		                       {
			                       static_cast<EchoTun*>(poll->data)->read_burst();
		                       }
	                       }))
	{
		poll_.reset();
		return Err::io;
	}
	return Err::ok;
}

void EchoTun::stop() noexcept
{
	poll_.reset();
}

int EchoTun::worker_fd() const noexcept
{
	return worker_end_.get();
}

std::uint64_t EchoTun::answered() const noexcept
{
	return answered_;
}

void EchoTun::read_burst() noexcept
{
	for (std::size_t i = 0; BURST > i; ++i)
	{
		const ssize_t got = ::read(own_end_.get(), packet_.data(), packet_.size());

		if (0 >= got)
		{
			return; // EAGAIN, or the worker's end is gone
		}
		const std::span<std::uint8_t> packet(packet_.data(), static_cast<std::size_t>(got));

		if (make_echo_reply(packet, server_, server6_) &&
		    0 < ::write(own_end_.get(), packet.data(), packet.size()))
		{
			++answered_;
		}
	}
}

} // namespace vpn::server
