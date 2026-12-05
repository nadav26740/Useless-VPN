/**
 * @file known_hosts.hpp
 * @brief Server trust on first use (SRD/docs/04-config-and-control.md §3, decision P1).
 *
 * Main reads the entry for CONNECT and adds one after an accepted prompt. The network thread only
 * compares, with check_host_key(), on its copy of the entry.
 */
#ifndef VPN_CLIENT_KNOWN_HOSTS_HPP
#define VPN_CLIENT_KNOWN_HOSTS_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/tun_config.hpp"

#include <optional>
#include <string>

namespace vpn::client
{

/** What the server's key is compared with the known one. */
enum class HostKeyCheck
{
	matches, /**< Go on. */
	unknown, /**< Ask the user. */
	changed  /**< Fatal: there is no override. */
};

/**
 * @brief Compares the key a server presented with the known one.
 * @param known The known_hosts entry for the server, if any.
 * @param presented The key in the server's certificate.
 * @return The result.
 */
[[nodiscard]] HostKeyCheck check_host_key(const std::optional<crypto::PublicKey>& known,
                                          const crypto::PublicKey& presented) noexcept;

/**
 * @brief The log line for a changed key: `HOST KEY CHANGED for <ip>` with both fingerprints.
 * @param server Server IPv4.
 * @param known The key in known_hosts.
 * @param presented The key the server presented.
 * @return The text.
 */
[[nodiscard]] std::string host_key_changed_text(const TunConfig::Ip4& server,
                                                const crypto::PublicKey& known,
                                                const crypto::PublicKey& presented);

/** The known_hosts file. Runs on the main thread. */
class KnownHostsStore
{
public:
	/** @param path known_hosts file. A missing file counts as empty. */
	explicit KnownHostsStore(std::string path);

	/**
	 * @brief Looks up a server.
	 * @param server Server IPv4.
	 * @param key Receives its key, or nothing when it's unknown or on failure.
	 * @return Err::ok, Err::io when the file can't be read, or Err::protocol for a malformed line.
	 */
	Err lookup(const TunConfig::Ip4& server, std::optional<crypto::PublicKey>& key) const;

	/**
	 * @brief Trusts a server's key after the user accepted it. The file is replaced in one step.
	 * @param server Server IPv4.
	 * @param key The key the user accepted.
	 * @return Err::ok, also when the same key is already there; Err::busy when another key is there
	 *         for this server, which is never replaced; otherwise the errors of lookup() or Err::io
	 *         when writing fails.
	 */
	Err accept(const TunConfig::Ip4& server, const crypto::PublicKey& key);

	/** @return The file. */
	[[nodiscard]] const std::string& path() const noexcept;

private:
	std::string path_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_KNOWN_HOSTS_HPP
