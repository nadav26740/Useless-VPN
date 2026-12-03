/**
 * @file tun.hpp
 * @brief Opens TUN devices (SRD/docs/05-os-integration.md §2).
 */
#ifndef VPN_OS_TUN_HPP
#define VPN_OS_TUN_HPP

#include "vpn/unique_fd.hpp"

#include <optional>
#include <string>

namespace vpn::os
{

struct TunOptions
{
	std::string name;         /**< Interface name. "tun%d" lets the kernel pick the number. */
	bool multi_queue = false; /**< Allow more than one queue. All queues must set it. */
	bool exclusive = false;   /**< Fail when the interface exists. */
};

/** One queue of a TUN device. The device disappears when its last queue is closed. */
struct Tun
{
	UniqueFd fd; /**< Non-blocking. One raw IP packet per read or write. */
	std::string name;
};

/**
 * @brief Creates a TUN device, or opens another queue of an existing multi-queue device. Needs
 *        CAP_NET_ADMIN.
 * @param options What to open.
 * @param error Receives a readable message on failure.
 * @return The queue and the interface's real name, or nothing on failure.
 */
std::optional<Tun> open_tun(const TunOptions& options, std::string& error);

} // namespace vpn::os

#endif // VPN_OS_TUN_HPP
