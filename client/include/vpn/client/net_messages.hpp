/**
 * @file net_messages.hpp
 * @brief Bridge messages between the client's main thread and its network thread
 *        (SRD/docs/03-client-architecture.md §2), and the network thread's timings.
 */
#ifndef VPN_CLIENT_NET_MESSAGES_HPP
#define VPN_CLIENT_NET_MESSAGES_HPP

#include "vpn/client/settings.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/crypto.hpp"
#include "vpn/hello.hpp"
#include "vpn/loop/bridge.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tun_config.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <sys/types.h>
#include <variant>

namespace vpn::client
{

/** Where IP packets travel. */
enum class DataTransport : std::uint8_t
{
	tcp,
	udp
};

/** @return "tcp" or "udp". */
const char* to_string(DataTransport transport) noexcept;

/** Packets of the sessions so far, for `status` (SRD/docs/04-config-and-control.md §4). */
struct PacketCounters
{
	std::uint64_t rx_packets = 0; /**< Written to tun0. */
	std::uint64_t tx_packets = 0; /**< Sent to the server. */
	std::uint64_t dropped = 0;
	std::uint64_t rx_bytes = 0; /**< IP bytes of rx_packets. */
	std::uint64_t tx_bytes = 0; /**< IP bytes of tx_packets, before framing and sealing. */

	PacketCounters& operator+=(const PacketCounters& more) noexcept
	{
		rx_packets += more.rx_packets;
		tx_packets += more.tx_packets;
		dropped += more.dropped;
		rx_bytes += more.rx_bytes;
		tx_bytes += more.tx_bytes;
		return *this;
	}
};

/** How long the network thread waits (SRD/docs/02-protocol.md §10). Tests shorten them. */
struct NetTimings
{
	std::uint64_t connect_ms = proto::CONNECT_TIMEOUT_MS;
	std::uint64_t handshake_ms = proto::HANDSHAKE_TIMEOUT_MS;
	std::uint64_t tun_config_ms = proto::TUN_CONFIG_TIMEOUT_MS;
	std::uint64_t quiet_ms = proto::QUIET_MS;
	std::uint64_t dead_ms = proto::DEAD_MS;
	std::uint64_t probe_timeout_ms = proto::UDP_PROBE_TIMEOUT_MS;
	std::uint64_t switch_timeout_ms = proto::UDP_SWITCH_TIMEOUT_MS;
	std::uint64_t rekey_timeout_ms = proto::REKEY_TIMEOUT_MS;
	std::uint64_t rekey_probe_ms = 1000; /**< UDP_PROBE repeat while a new key waits for a packet. */
	std::uint64_t tick_ms = 1000;        /**< ControlModule's clock. */
	std::uint64_t linger_ms = 1000;      /**< Time for the last CLOSE to get out. */
};

namespace net
{

/** Start a session. */
struct Connect
{
	Settings settings;                        /**< Server, ports, UDP and rekey settings. */
	uid_t key_owner = 0;                      /**< Required owner of settings.client_key. */
	std::optional<crypto::PublicKey> host_key; /**< The known_hosts entry for the server. */
};

/** tun0 is set up: forward data. */
struct StartData
{
	int tun_fd = -1;          /**< Lent by main's NetworkSetup until STOPPED. */
	bool tun_offload = false; /**< tun0 has offloads (NetworkSetup::tun_offload()). */
};

/** A changed runtime setting: `tunnel.udp_enabled`, `tunnel.udp_silent_drop` or
 *  `tunnel.rekey_interval_s`. Only `tunnel.udp_enabled` gets a SettingResult. */
struct ApplySetting
{
	std::string key; /**< "section.key". */
	std::string value;
};

/** End the session. The network thread answers with Stopped. */
struct Stop
{
	bool send_close = false; /**< Send CLOSE first. The thread's loop then ends. */
	ctrl::Code reason = ctrl::Code::normal;
};

/** Asks for the packet counters. The network thread answers with Stats. */
struct QueryStats
{
	std::uint64_t query = 0; /**< Echoed in Stats. */
};

using Command = std::variant<Connect, StartData, ApplySetting, Stop, QueryStats>;

/** The server isn't in known_hosts. The connection is closed. */
struct FingerprintRequest
{
	TunConfig::Ip4 server_ip{};
	crypto::PublicKey server_pub{};
};

/** TUN_CONFIG or WELCOME arrived and the transport is chosen. */
struct SessionEstablished
{
	TunConfig config;
	DataTransport transport = DataTransport::tcp;
	PeerInfo server{};
};

/** Result of APPLY_SETTING for `tunnel.udp_enabled`. */
struct SettingResult
{
	std::string key;
	bool applied = false;
	std::string reason; /**< Why it was rejected. */
};

/** A running session moved its IP packets to another transport: a UDP switch or a fallback. */
struct TransportChanged
{
	DataTransport transport = DataTransport::tcp;
	std::string reason; /**< "udp_enabled", "udp_disabled" or "fallback <CODE>". */
};

/** Answer to QueryStats: every session since the thread started. */
struct Stats
{
	std::uint64_t query = 0;
	PacketCounters counters;
};

/** The session ended and the client should reconnect. */
struct ConnectionLost
{
	std::string reason;
};

/** The client must terminate. */
struct Fatal
{
	std::string reason;
};

/** STOP is done: every handle is closed and every key is wiped. */
struct Stopped
{
};

using Event =
    std::variant<FingerprintRequest, SessionEstablished, SettingResult, TransportChanged, Stats,
                 ConnectionLost, Fatal, Stopped>;

} // namespace net

/** Main ↔ network thread. */
using NetBridge = loop::Bridge<net::Command, net::Event>;

} // namespace vpn::client

#endif // VPN_CLIENT_NET_MESSAGES_HPP
