/**
 * @file sysctl.hpp
 * @brief Reads and writes kernel settings under /proc/sys.
 */
#ifndef VPN_OS_SYSCTL_HPP
#define VPN_OS_SYSCTL_HPP

#include "vpn/error.hpp"

#include <string>

namespace vpn::os
{

/** Kernel settings. Names are paths, e.g. "net/ipv4/ip_forward". */
class Sysctl
{
public:
	/** @param root Folder that holds the settings. Tests pass a temporary one. */
	explicit Sysctl(std::string root = "/proc/sys");

	/**
	 * @brief Reads a setting.
	 * @param name Setting.
	 * @param value Receives the value without its newline. Unchanged on failure.
	 * @param error Receives a readable message on failure.
	 * @return Err::ok or Err::io.
	 */
	Err read(const std::string& name, std::string& value, std::string& error) const;

	/**
	 * @brief Changes a setting. It must exist.
	 * @param name Setting.
	 * @param value New value, without a newline.
	 * @param error Receives a readable message on failure.
	 * @return Err::ok or Err::io.
	 */
	Err write(const std::string& name, const std::string& value, std::string& error) const;

private:
	std::string root_;
};

} // namespace vpn::os

#endif // VPN_OS_SYSCTL_HPP
