/**
 * @file forwarding.hpp
 * @brief IP forwarding on and back (SRD/docs/11-server-os-integration.md §1, §3, §5).
 *
 * The old value is recorded in the state file before the setting changes: `ipv4_forward_old`, and
 * `ipv6_forward_old` only with IPv6. A setting that already has the wanted value is not written: in
 * a container /proc/sys may be read-only, and the container's own setup turned forwarding on.
 */
#ifndef VPN_SERVER_FORWARDING_HPP
#define VPN_SERVER_FORWARDING_HPP

#include "vpn/error.hpp"
#include "vpn/os/state_file.hpp"
#include "vpn/os/sysctl.hpp"

#include <string>
#include <string_view>

namespace vpn::server
{

inline constexpr std::string_view IPV4_FORWARD = "net/ipv4/ip_forward";
inline constexpr std::string_view IPV6_FORWARD = "net/ipv6/conf/all/forwarding";

/** Forwarding through /proc/sys. Runs on the main thread. Errors put a message in error. */
class SysctlForwarding
{
public:
	/** @param sysctl Where the settings are. Tests pass a temporary folder. */
	explicit SysctlForwarding(os::Sysctl sysctl);

	/**
	 * @brief Turns forwarding on, after recording the old values.
	 * @param ipv6 Also IPv6 forwarding.
	 * @param state The state file.
	 * @param error See above.
	 * @return Err::ok or Err::io. A value that can't be recorded isn't changed.
	 */
	Err enable(bool ipv6, os::StateFile& state, std::string& error);

	/**
	 * @brief Puts an old value back. Works after the privilege drop while CAP_NET_ADMIN is kept.
	 * @param key `ipv4_forward_old` or `ipv6_forward_old`.
	 * @param old_value The recorded value.
	 * @param error See above.
	 * @return Err::ok, Err::invalid for another key or a value that isn't 0 or 1, or Err::io.
	 */
	Err restore(std::string_view key, const std::string& old_value, std::string& error) const;

private:
	Err enable_one(std::string_view name, std::string_view key, os::StateFile& state,
	               std::string& error);

	/** @brief Writes a value, unless the setting has it already. @return Err::ok or Err::io. */
	Err set(std::string_view name, const std::string& value, std::string& error) const;

	os::Sysctl sysctl_;
};

} // namespace vpn::server

#endif // VPN_SERVER_FORWARDING_HPP
