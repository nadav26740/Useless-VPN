/**
 * @file privilege.hpp
 * @brief Checks and drops root privileges (SRD/docs/11-server-os-integration.md §4).
 */
#ifndef VPN_OS_PRIVILEGE_HPP
#define VPN_OS_PRIVILEGE_HPP

#include "vpn/error.hpp"

#include <string>

namespace vpn::os
{

/**
 * @brief Checks the privileges that changing the network needs.
 * @return Whether this thread is root or has CAP_NET_ADMIN. false when the kernel doesn't tell.
 */
[[nodiscard]] bool has_net_admin() noexcept;

/**
 * @brief Switches from root to a user for good, and keeps only CAP_NET_ADMIN and
 *        CAP_NET_BIND_SERVICE. Call it on the main thread before any other thread exists, because
 *        capabilities belong to threads.
 * @param user User name.
 * @param error Receives a readable message on failure.
 * @return Err::ok, Err::invalid when the user doesn't exist, or Err::io when a step fails. After
 *         Err::io the process may be half dropped, so it must exit.
 */
Err drop_privileges(const std::string& user, std::string& error);

} // namespace vpn::os

#endif // VPN_OS_PRIVILEGE_HPP
