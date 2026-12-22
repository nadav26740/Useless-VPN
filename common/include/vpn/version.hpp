/**
 * @file version.hpp
 * @brief The version of this program, from the project() line in CMakeLists.txt.
 */
#ifndef VPN_VERSION_HPP
#define VPN_VERSION_HPP

#include <string_view>

namespace vpn
{

/**
 * @brief What HELLO and WELCOME say about this program. Only for logs and status: no behaviour may
 *        depend on it (SRD/docs/02-protocol.md §4.6).
 * @return E.g. "0.9.6".
 */
[[nodiscard]] std::string_view software_version() noexcept;

} // namespace vpn

#endif // VPN_VERSION_HPP
