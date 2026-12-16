/**
 * @file dns.hpp
 * @brief DNS through /etc/resolv.conf (SRD/docs/05-os-integration.md §4, §6).
 *
 * The state file's [dns] section says how to restore: `mode = file` copies `backup` back into place
 * and deletes it, `mode = symlink` recreates the link to `symlink_target`. `mode` is recorded last, after what
 * restoring needs, so undoing it finds the rest still recorded.
 */
#ifndef VPN_CLIENT_DNS_HPP
#define VPN_CLIENT_DNS_HPP

#include "vpn/error.hpp"
#include "vpn/os/state_file.hpp"
#include "vpn/tun_config.hpp"

#include <span>
#include <string>
#include <sys/types.h>

namespace vpn::client
{

/** The system's DNS servers. Runs on the main thread. Errors put a readable message in error. */
class IDnsManager
{
public:
	IDnsManager() = default;
	virtual ~IDnsManager() = default;
	IDnsManager(const IDnsManager&) = delete;
	IDnsManager& operator=(const IDnsManager&) = delete;

	/**
	 * @brief Makes the system use these servers. The first time, the original is saved and recorded
	 *        in the state file before it changes. When [dns] is already recorded, only the servers
	 *        change.
	 * @param servers At least one server.
	 * @param state The state file.
	 * @param error See above.
	 * @return Err::ok, Err::invalid for an empty list, or Err::io. When the state file can't record a
	 *         step, that step isn't done.
	 */
	virtual Err apply(std::span<const TunConfig::Ip4> servers, os::StateFile& state,
	                  std::string& error) = 0;

	/**
	 * @brief Puts the original back, as [dns] in the state file describes it. Restoring twice, or with
	 *        nothing recorded, succeeds.
	 * @param state The state file. Not changed: the caller forgets the entries.
	 * @param error See above.
	 * @return Err::ok or Err::io.
	 */
	virtual Err restore(const os::StateFile& state, std::string& error) = 0;
};

/** @brief resolv.conf text: one `nameserver <ip>` line per server. */
[[nodiscard]] std::string resolv_conf_text(std::span<const TunConfig::Ip4> servers);

/** DNS by replacing resolv.conf. */
class ResolvConfDns final : public IDnsManager
{
public:
	/**
	 * @param resolv_conf Normally /etc/resolv.conf. Tests pass another path.
	 * @param backup Where the original goes, normally /var/lib/vpnclient/resolv.conf.bak.
	 */
	ResolvConfDns(std::string resolv_conf, std::string backup);

	Err apply(std::span<const TunConfig::Ip4> servers, os::StateFile& state,
	          std::string& error) override;
	Err restore(const os::StateFile& state, std::string& error) override;

private:
	Err save_original(os::StateFile& state, std::string& error);
	Err replace(const std::string& text, mode_t mode, std::string& error) const;
	Err restore_file(const std::string& backup, std::string& error) const;

	std::string resolv_conf_;
	std::string backup_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_DNS_HPP
