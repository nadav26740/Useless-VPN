/**
 * @file data_session.hpp
 * @brief The part of a session that the data path uses (SRD/docs/09-server-architecture.md §5).
 *
 * ServerSession owns it, and only the session's worker touches it.
 */
#ifndef VPN_SERVER_DATA_SESSION_HPP
#define VPN_SERVER_DATA_SESSION_HPP

#include "vpn/keys.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/packet.hpp"
#include "vpn/server/slots.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstdint>
#include <memory>
#include <netinet/in.h>
#include <optional>

namespace vpn::server
{

enum class Transport : std::uint8_t
{
	tcp,
	udp
};

/** Traffic of one session, for the admin socket. */
struct SessionCounters
{
	std::uint64_t rx_packets = 0;
	std::uint64_t tx_packets = 0;
	std::uint64_t dropped = 0;
};

/** Can't be copied or moved, because codec refers to keys. */
struct DataSession
{
	std::uint32_t session_id = 0;
	TunConfig::Ip4 tun_ip{};
	std::optional<TunIp6> tun_ip6;

	loop::HandlePtr<uv_tcp_t> tcp;
	std::unique_ptr<TlsSession> tls;
	SessionKeys keys{ Role::server };
	PacketCodec codec{ keys };

	bool udp_allowed = false;             /**< Set by UDP_REGISTER. */
	Transport transport = Transport::tcp; /**< Where the client's last data came from. */
	sockaddr_in udp_peer{};               /**< Source of the last valid UDP packet. */
	std::uint64_t last_valid_ms = 0;      /**< Loop time of the last valid packet or frame. */
	SessionCounters counters;
	// Test mode (SRD/docs/07-test-server.md).
	std::uint32_t ignored_heartbeats = 0; /**< HEARTBEATs ignored so far, for --drop-heartbeats. */
	std::uint64_t muted_until_ms = 0;     /**< Nothing is sent before this loop time: --blackhole. */
};

/** A worker's own sessions by slot. nullptr means none. It doesn't own them. */
using SessionTable = std::array<DataSession*, SLOT_COUNT>;

} // namespace vpn::server

#endif // VPN_SERVER_DATA_SESSION_HPP
