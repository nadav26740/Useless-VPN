/**
 * @file tun_config.hpp
 * @brief The TUN_CONFIG payload: what the server tells a client about its tunnel
 *        (SRD/docs/02-protocol.md §6.1).
 */
#ifndef VPN_TUN_CONFIG_HPP
#define VPN_TUN_CONFIG_HPP

#include "vpn/error.hpp"
#include "vpn/protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace vpn
{

/** IPv6 address of one client, in network byte order. */
struct TunIp6
{
	std::array<std::uint8_t, 16> ip{};
	std::uint8_t prefix_len = 64; /**< 1 to 128. */

	bool operator==(const TunIp6&) const = default;
};

/** Tunnel settings of one client. Addresses are in network byte order. */
struct TunConfig
{
	using Ip4 = std::array<std::uint8_t, 4>;

	static constexpr std::uint8_t PREFIX_LEN = 24;
	static constexpr std::size_t MAX_DNS = 3;

	Ip4 tun_ip{};
	std::uint8_t prefix_len = PREFIX_LEN; /**< Always PREFIX_LEN. */
	std::uint32_t session_id = 0;
	std::uint16_t mtu = proto::DEFAULT_MTU; /**< MIN_MTU to MAX_MTU. */
	std::optional<TunIp6> tun_ip6;
	std::vector<Ip4> dns; /**< At most MAX_DNS servers. Empty means none are pushed. */

	bool operator==(const TunConfig&) const = default;
};

/**
 * @brief Checks the ranges given in TunConfig.
 * @param config Settings of one client.
 * @return False when a value can't be sent or accepted.
 */
[[nodiscard]] bool is_valid(const TunConfig& config) noexcept;

/**
 * @brief Encodes a TUN_CONFIG payload.
 * @param config Settings to encode.
 * @param out The payload is appended to it. Unchanged on failure.
 * @return Err::ok, or Err::invalid when a value is outside the range given in TunConfig.
 */
Err encode(const TunConfig& config, std::vector<std::uint8_t>& out);

/**
 * @brief Decodes a TUN_CONFIG payload.
 * @param in The whole payload.
 * @param out Receives the settings. Unchanged on failure.
 * @return Err::ok, or Err::protocol when the length doesn't match the features exactly, a reserved
 *         bit is set or a value is out of range.
 */
Err decode(std::span<const std::uint8_t> in, TunConfig& out);

} // namespace vpn

#endif // VPN_TUN_CONFIG_HPP
