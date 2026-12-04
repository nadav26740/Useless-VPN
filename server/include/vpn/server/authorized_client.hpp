/**
 * @file authorized_client.hpp
 * @brief One user of the server: a line of authorized_clients
 *        (SRD/docs/10-server-config-and-admin.md §3).
 */
#ifndef VPN_SERVER_AUTHORIZED_CLIENT_HPP
#define VPN_SERVER_AUTHORIZED_CLIENT_HPP

#include "vpn/crypto.hpp"
#include "vpn/tun_config.hpp"

#include <optional>
#include <string>

namespace vpn::server
{

struct AuthorizedClient
{
	std::string name;                        /**< Unique. See bundle::valid_name(). */
	crypto::PublicKey key{};                 /**< Unique. */
	std::optional<TunConfig::Ip4> pinned_ip; /**< Unique, in the subnet, not the server's. */

	bool operator==(const AuthorizedClient&) const = default;
};

} // namespace vpn::server

#endif // VPN_SERVER_AUTHORIZED_CLIENT_HPP
