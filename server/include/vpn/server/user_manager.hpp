/**
 * @file user_manager.hpp
 * @brief Creates, deletes and lists users (SRD/docs/10-server-config-and-admin.md §4).
 *
 * It runs on the main thread. After a change, main sends SET_AUTHORIZED with clients().
 */
#ifndef VPN_SERVER_USER_MANAGER_HPP
#define VPN_SERVER_USER_MANAGER_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/file_error.hpp"
#include "vpn/server/authorized.hpp"
#include "vpn/server/server_settings.hpp"

#include <chrono>
#include <cstddef>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

/** What create_user() made. */
struct CreatedUser
{
	std::string bundle_path;
	std::string fingerprint; /**< SHA256:<base64>. */
};

/** Tells the tunnel IPv4 of a connected client, or nullopt when it's offline. */
using OnlineLookup = std::function<std::optional<TunConfig::Ip4>(const crypto::PublicKey&)>;

class UserManager
{
public:
	/**
	 * @brief Creates a manager without users. Call load() next.
	 * @param settings Paths, the subnet, and what goes into a bundle.
	 * @param host_key The server's public key, for the bundles.
	 */
	UserManager(const ServerSettings& settings, const crypto::PublicKey& host_key);

	/**
	 * @brief Reads authorized_clients. Used at startup and by `reload`. On failure the old list
	 *        stays.
	 * @param error Receives the first problem.
	 * @return Err::ok, Err::io when the file can't be read, or Err::protocol when it's invalid.
	 */
	Err load(FileError& error);

	/**
	 * @brief Creates a user: a new key, its bundle file and its authorized_clients line.
	 * @param name User name.
	 * @param now Time written into the bundle.
	 * @param out Receives the bundle's path and the key's fingerprint.
	 * @param reason Receives the cause of Err::io.
	 * @return Err::ok, Err::invalid for a bad name, Err::busy when the name exists, Err::crypto, or
	 *         Err::io. On failure no file is left behind.
	 */
	Err create_user(std::string_view name, std::chrono::system_clock::time_point now,
	                CreatedUser& out, std::string& reason);

	/**
	 * @brief Removes a user's line, then deletes its bundle, if there is one.
	 * @param name User name.
	 * @param reason Receives the cause of Err::io.
	 * @return Err::ok, Err::invalid when there is no such user, or Err::io. When only the bundle
	 *         couldn't be deleted, the user is removed anyway, and reason names the bundle.
	 */
	Err delete_user(std::string_view name, std::string& reason);

	/**
	 * @brief Makes the rows of `list_users`.
	 * @param online Finds the session of a key.
	 * @return One row per user, without the "ROW " prefix.
	 */
	[[nodiscard]] std::vector<std::string> list_rows(const OnlineLookup& online) const;

	/** @return Every user. */
	[[nodiscard]] std::vector<AuthorizedClient> clients() const;

	/** @return Number of users. */
	[[nodiscard]] std::size_t size() const;

private:
	[[nodiscard]] std::string bundle_path(std::string_view name) const;

	ServerSettings settings_;
	crypto::PublicKey host_key_;
	AuthorizedClients users_;
};

} // namespace vpn::server

#endif // VPN_SERVER_USER_MANAGER_HPP
