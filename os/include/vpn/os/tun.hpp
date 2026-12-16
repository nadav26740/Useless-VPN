/**
 * @file tun.hpp
 * @brief Opens TUN devices (SRD/docs/05-os-integration.md §2).
 */
#ifndef VPN_OS_TUN_HPP
#define VPN_OS_TUN_HPP

#include "vpn/error.hpp"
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
	/** Put a virtio-net header (vpn/offload.hpp) before each packet. All queues must set it. */
	bool vnet_header = false;
};

/** One queue of a TUN device. The device disappears when its last queue is closed. */
struct Tun
{
	UniqueFd fd; /**< Non-blocking. One IP packet per read or write, after a virtio-net header if
	                  asked for. */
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

/**
 * @brief Lets the kernel give a TUN device opened with a virtio-net header TCP and UDP packets of up
 *        to 64 KB and packets whose checksum is left to complete (TUN_F_CSUM, TUN_F_TSO4,
 *        TUN_F_TSO6, TUN_F_TSO_ECN, TUN_F_USO4, TUN_F_USO6). A kernel without the UDP ones (before
 *        6.2) is asked again for the others. It applies to the whole device, every queue.
 * @param fd A queue of the device.
 * @param error Receives a readable message on failure, or when only the UDP offloads are missing.
 *        Otherwise it isn't changed.
 * @return Err::ok, or Err::io when the kernel refuses: then the device works without offloads.
 */
Err enable_tun_offload(int fd, std::string& error);

} // namespace vpn::os

#endif // VPN_OS_TUN_HPP
