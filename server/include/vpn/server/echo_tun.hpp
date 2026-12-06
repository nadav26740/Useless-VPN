/**
 * @file echo_tun.hpp
 * @brief Test mode `--no-tun` (SRD/docs/07-test-server.md): instead of a vpns0 queue, a worker gets
 *        one end of a socket pair. EchoTun sits on the other end: it answers ICMP echo requests for
 *        the server's own addresses and drops everything else.
 */
#ifndef VPN_SERVER_ECHO_TUN_HPP
#define VPN_SERVER_ECHO_TUN_HPP

#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/tun_config.hpp"
#include "vpn/unique_fd.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>

namespace vpn::server
{

/**
 * @brief Turns an ICMP or ICMPv6 echo request for the server into its reply, in place: the
 *        addresses are swapped, the type changed and the checksum made again.
 * @param packet An IPv4 or IPv6 packet, without extension headers.
 * @param server The server's IPv4 address in the subnet (.1).
 * @param server6 The server's IPv6 address, or nullopt without IPv6.
 * @return true when the packet is now a reply to send back. false leaves it unchanged: anything
 *         else, including a truncated packet.
 */
bool make_echo_reply(std::span<std::uint8_t> packet, const TunConfig::Ip4& server,
                     const std::optional<std::array<std::uint8_t, 16>>& server6) noexcept;

/** One worker's stand-in for vpns0. Runs on that worker's loop. */
class EchoTun
{
public:
	/**
	 * @param server The server's IPv4 address in the subnet (.1).
	 * @param server6 The server's IPv6 address, or nullopt without IPv6.
	 */
	EchoTun(const TunConfig::Ip4& server, const std::optional<std::array<std::uint8_t, 16>>& server6);

	EchoTun(const EchoTun&) = delete;
	EchoTun& operator=(const EchoTun&) = delete;

	/**
	 * @brief Makes the socket pair and starts answering on the loop.
	 * @param loop The worker's loop.
	 * @return Err::ok, or Err::io when the socket pair or the poll handle can't be made.
	 */
	Err start(loop::EventLoop& loop);

	/** @brief Stops answering. The handle closes on the next loop turn. */
	void stop() noexcept;

	/** @return The worker's end, to use in place of a vpns0 queue, or -1 before start(). */
	[[nodiscard]] int worker_fd() const noexcept;

	/** @return Echo requests answered. */
	[[nodiscard]] std::uint64_t answered() const noexcept;

private:
	void read_burst() noexcept;

	TunConfig::Ip4 server_;
	std::optional<std::array<std::uint8_t, 16>> server6_;
	UniqueFd worker_end_;
	UniqueFd own_end_;
	loop::HandlePtr<uv_poll_t> poll_;
	std::array<std::uint8_t, 65536> packet_{};
	std::uint64_t answered_ = 0;
};

} // namespace vpn::server

#endif // VPN_SERVER_ECHO_TUN_HPP
