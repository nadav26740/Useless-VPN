/**
 * @file authorized.hpp
 * @brief The authorized_clients file (SRD/docs/10-server-config-and-admin.md §3).
 */
#ifndef VPN_SERVER_AUTHORIZED_HPP
#define VPN_SERVER_AUTHORIZED_HPP

#include "vpn/error.hpp"
#include "vpn/file_error.hpp"
#include "vpn/server/authorized_client.hpp"
#include "vpn/tun_config.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

/** The users, with the file's comments and blank lines. A call that fails changes nothing. */
class AuthorizedClients
{
public:
	/**
	 * @brief Creates an empty list.
	 * @param subnet The VPN's /24 subnet, which pinned addresses must be in.
	 */
	explicit AuthorizedClients(TunConfig::Ip4 subnet) noexcept;

	/**
	 * @brief Replaces the list with the contents of a file.
	 * @param text The whole file.
	 * @param error Receives the first problem.
	 * @return Err::ok or Err::protocol.
	 */
	Err parse(std::string_view text, FileError& error);

	/**
	 * @brief Reads a file and parses it.
	 * @param path File path.
	 * @param error Receives the first problem.
	 * @return Err::ok, Err::io when the file can't be read, or Err::protocol.
	 */
	Err load(const std::string& path, FileError& error);

	/**
	 * @brief Writes the file atomically with mode 0600.
	 * @param path File path.
	 * @return Err::ok or Err::io.
	 */
	[[nodiscard]] Err save(const std::string& path) const;

	/**
	 * @brief Adds a user at the end.
	 * @param client User.
	 * @return Err::ok, Err::busy when the name, key or pinned address is taken, or Err::invalid when
	 *         the name or the pinned address isn't allowed.
	 */
	Err add(const AuthorizedClient& client);

	/**
	 * @brief Removes a user.
	 * @param name User name.
	 * @return false when there is no such user.
	 */
	bool remove(std::string_view name);

	/**
	 * @brief Finds a user.
	 * @param name User name.
	 * @return The user, or nullopt.
	 */
	[[nodiscard]] std::optional<AuthorizedClient> find(std::string_view name) const;

	/** @return Every user, in the order of the file. */
	[[nodiscard]] std::vector<AuthorizedClient> clients() const;

	/** @return The file's contents. */
	[[nodiscard]] std::string text() const;

private:
	struct Line
	{
		std::string raw; // without its newline
		std::optional<AuthorizedClient> client;
	};

	[[nodiscard]] static const char* conflict(const std::vector<Line>& lines,
	                                          const AuthorizedClient& client);
	[[nodiscard]] bool pin_allowed(const AuthorizedClient& client) const noexcept;

	TunConfig::Ip4 subnet_;
	std::vector<Line> lines_;
};

} // namespace vpn::server

#endif // VPN_SERVER_AUTHORIZED_HPP
