/**
 * @file bundle.hpp
 * @brief User bundles: SRD/docs/10-server-config-and-admin.md §5.
 *
 * A bundle is a text file with everything a new client needs: its secret key, the server's
 * known_hosts line and a client.conf.
 */
#ifndef VPN_BUNDLE_HPP
#define VPN_BUNDLE_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/keyfile.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace vpn::bundle
{

inline constexpr std::size_t MAX_SIZE = std::size_t{ 64 } * 1024;
inline constexpr std::size_t MAX_NAME = 32;
inline constexpr std::size_t MAX_CREATED = 31;

struct Bundle
{
	std::string name;    /**< See valid_name(). */
	std::string created; /**< See format_time(). */
	crypto::SecretKey seed;
	keyfile::KnownHost server;
	std::string client_conf;
};

/**
 * @brief Checks a user name: 1 to 32 characters out of a-z, 0-9, '_' and '-'.
 * @param name Name.
 * @return true when valid.
 */
bool valid_name(std::string_view name) noexcept;

/**
 * @brief Formats a time as UTC, e.g. `2026-11-30T16:52:00Z`.
 * @param time Time.
 * @return The text.
 */
std::string format_time(std::chrono::system_clock::time_point time);

/**
 * @brief Makes the client.conf of a new user.
 * @param server_ip Server's public IPv4.
 * @param tcp_port Server's TCP port.
 * @param udp_port Server's UDP port.
 * @return The text.
 */
std::string make_client_conf(std::string_view server_ip, std::uint16_t tcp_port,
                             std::uint16_t udp_port);

/**
 * @brief Writes a bundle as text.
 * @param bundle Bundle.
 * @param out Receives the text. It holds the seed, so wipe() it after use. Unchanged on failure.
 * @return Err::ok, or Err::invalid when parse() wouldn't accept the result.
 */
Err serialize(const Bundle& bundle, std::string& out);

/**
 * @brief Parses a bundle.
 * @param text Text, at most MAX_SIZE bytes.
 * @param out Receives the bundle. Unchanged on failure.
 * @return Err::ok, or Err::protocol when the text breaks the format in any way.
 */
Err parse(std::string_view text, Bundle& out);

/**
 * @brief Writes a bundle file with mode 0600.
 * @param path File path. An existing file is replaced.
 * @param bundle Bundle.
 * @return Err::ok; Err::invalid as in serialize(), or when the existing file isn't a regular file
 *         of the current user; Err::io.
 */
Err save(const std::string& path, const Bundle& bundle);

/**
 * @brief Reads a bundle file.
 * @param path File path.
 * @param out Receives the bundle. Unchanged on failure.
 * @return Err::ok, Err::io when the file can't be read or is too large, or Err::protocol.
 */
Err load(const std::string& path, Bundle& out);

} // namespace vpn::bundle

#endif // VPN_BUNDLE_HPP
