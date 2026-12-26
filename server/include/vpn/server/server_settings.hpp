/**
 * @file server_settings.hpp
 * @brief server.conf (SRD/docs/10-server-config-and-admin.md §1).
 */
#ifndef VPN_SERVER_SERVER_SETTINGS_HPP
#define VPN_SERVER_SERVER_SETTINGS_HPP

#include "vpn/error.hpp"
#include "vpn/file_error.hpp"
#include "vpn/key_exchange.hpp"
#include "vpn/log.hpp"
#include "vpn/protocol.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

/** Every server setting. Addresses are in network byte order. */
struct ServerSettings
{
	// [server]
	TunConfig::Ip4 listen{};
	std::uint16_t tcp_port = proto::DEFAULT_TCP_PORT;
	std::uint16_t udp_port = proto::DEFAULT_UDP_PORT;
	TunConfig::Ip4 public_address{}; /**< Required. */
	std::uint32_t max_clients = 250;
	std::uint32_t workers = 0; /**< 1 to MAX_WORKERS, or 0 for default_workers(). */
	PostQuantum post_quantum = PostQuantum::optional; /**< Of the TLS key exchange. */

	// [network]
	TunConfig::Ip4 subnet{ 10, 8, 0, 0 }; /**< A /24, with a zero last octet. */
	std::uint16_t mtu = proto::DEFAULT_MTU;
	bool ipv6_enabled = false;
	std::array<std::uint8_t, 16> subnet6{ 0xFD, 0x00, 0x00, 0x08 }; /**< A /64. */
	std::string egress_interface; /**< Empty means the interface of the default route. */
	std::vector<TunConfig::Ip4> dns_servers{ { 1, 1, 1, 1 }, { 9, 9, 9, 9 } };
	bool allow_client_to_client = false;
	bool tun_offload = true; /**< TCP and UDP offloads on vpns0, when the kernel has them. */
	bool udp_offload = true; /**< UDP GSO and GRO on the UDP sockets, when the kernel has them. */

	// [limits]
	std::uint32_t handshakes_in_progress = proto::HANDSHAKES_IN_PROGRESS;
	std::uint32_t handshakes_per_ip = proto::HANDSHAKES_PER_IP;
	std::uint32_t lease_minutes = 5;
	std::uint32_t udp_rate_mbit = 1000; /**< To each client over UDP. 0: no limit. */

	// [logging]
	LogLevel log_level = LogLevel::info;
	std::string log_file; /**< Empty means stderr. */

	// [paths]
	std::string host_key = "/etc/vpnserver/host_key";
	std::string authorized_clients = "/etc/vpnserver/clients/authorized_clients";
	std::string users_dir = "/etc/vpnserver/clients/bundles";
	std::string admin_socket = "/run/vpnserver/admin.sock";
	std::string state_file = "/var/lib/vpnserver/state";

	// [process]
	std::string user = "vpnserver"; /**< Not checked here: the privilege drop fails without it. */
};

/** @return min(4, number of CPU cores), at least 1. */
[[nodiscard]] std::uint32_t default_workers() noexcept;

/**
 * @brief Reads server.conf. Keys that are missing keep their default.
 * @param text The whole file.
 * @param out Receives the settings. Unchanged on failure.
 * @param error Receives the first problem.
 * @return Err::ok, or Err::protocol for a syntax error, an unknown section or key, a bad value or a
 *         missing public_address.
 */
Err parse_server_settings(std::string_view text, ServerSettings& out, FileError& error);

/**
 * @brief Reads server.conf from a file.
 * @param path File path.
 * @param out Receives the settings. Unchanged on failure.
 * @param error Receives the first problem.
 * @return Err::ok, Err::io when the file can't be read, or as parse_server_settings().
 */
Err load_server_settings(const std::string& path, ServerSettings& out, FileError& error);

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_SETTINGS_HPP
