#include "vpn/server/forwarding.hpp"

#include <utility>

namespace vpn::server
{

namespace
{

constexpr std::string_view NETWORK = "network";
constexpr std::string_view IPV4_KEY = "ipv4_forward_old";
constexpr std::string_view IPV6_KEY = "ipv6_forward_old";

} // namespace

SysctlForwarding::SysctlForwarding(os::Sysctl sysctl) : sysctl_(std::move(sysctl))
{
}

Err SysctlForwarding::enable(bool ipv6, os::StateFile& state, std::string& error)
{
	if (const Err err = enable_one(IPV4_FORWARD, IPV4_KEY, state, error); Err::ok != err)
	{
		return err;
	}
	return ipv6 ? enable_one(IPV6_FORWARD, IPV6_KEY, state, error) : Err::ok;
}

Err SysctlForwarding::enable_one(std::string_view name, std::string_view key,
                                 os::StateFile& state, std::string& error)
{
	std::string old_value;

	if (const Err err = sysctl_.read(std::string(name), old_value, error); Err::ok != err)
	{
		return err;
	}
	// A crashed run may have left 1 behind: its record holds the value from before it.
	if (const std::optional<std::string> recorded = state.get(NETWORK, key))
	{
		old_value = *recorded;
	}
	if (Err::ok != state.record(NETWORK, key, old_value))
	{
		error = "can't record " + std::string(key) + " in the state file";
		return Err::io;
	}
	return set(name, "1", error);
}

Err SysctlForwarding::restore(std::string_view key, const std::string& old_value,
                              std::string& error) const
{
	if ("0" != old_value && "1" != old_value)
	{
		error = "bad recorded value for " + std::string(key) + ": " + old_value;
		return Err::invalid;
	}
	if (IPV4_KEY == key)
	{
		return set(IPV4_FORWARD, old_value, error);
	}
	if (IPV6_KEY == key)
	{
		return set(IPV6_FORWARD, old_value, error);
	}
	error = "not a forwarding key: " + std::string(key);
	return Err::invalid;
}

Err SysctlForwarding::set(std::string_view name, const std::string& value,
                          std::string& error) const
{
	const std::string path(name);
	std::string current;

	if (std::string ignored; Err::ok == sysctl_.read(path, current, ignored) && value == current)
	{
		return Err::ok;
	}
	return sysctl_.write(path, value, error);
}

} // namespace vpn::server
