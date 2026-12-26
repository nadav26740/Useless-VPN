/**
 * @file wifi.hpp
 * @brief Finds out whether a connected socket uses Wi-Fi (SRD/docs/03-client-architecture.md §3).
 */
#ifndef VPN_OS_WIFI_HPP
#define VPN_OS_WIFI_HPP

#include <string>

namespace vpn::os
{

/**
 * @brief Finds the interface that has a connected socket's own address.
 * @param fd Connected IPv4 socket.
 * @return Its name, or an empty string when that isn't known.
 */
[[nodiscard]] std::string interface_of(int fd);

/**
 * @brief Tells whether an interface is a Wi-Fi one.
 * @param interface Its name.
 * @param sysfs Where the kernel lists the interfaces. Only tests change it.
 * @return true for Wi-Fi. false for others, and when it isn't known, e.g. without /sys.
 */
[[nodiscard]] bool is_wifi(const std::string& interface,
                           const std::string& sysfs = "/sys/class/net");

} // namespace vpn::os

#endif // VPN_OS_WIFI_HPP
