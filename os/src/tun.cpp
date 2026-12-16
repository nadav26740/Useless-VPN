#include "vpn/os/tun.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>

#ifndef TUN_F_USO4
#define TUN_F_USO4 0x20 // linux/if_tun.h, Linux 6.2
#define TUN_F_USO6 0x40
#endif

namespace vpn::os
{

std::optional<Tun> open_tun(const TunOptions& options, std::string& error)
{
	struct ifreq request = {};
	int flags = IFF_TUN | IFF_NO_PI;

	if (IFNAMSIZ <= options.name.size())
	{
		error = "interface name too long: " + options.name;
		return std::nullopt;
	}
	if (options.multi_queue)
	{
		flags |= IFF_MULTI_QUEUE;
	}
	if (options.exclusive)
	{
		flags |= IFF_TUN_EXCL;
	}
	if (options.vnet_header)
	{
		flags |= IFF_VNET_HDR;
	}
	options.name.copy(request.ifr_name, IFNAMSIZ - 1);
	request.ifr_flags = static_cast<short>(flags);
	UniqueFd fd(::open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC));
	if (!fd)
	{
		error = std::string("can't open /dev/net/tun: ") + std::strerror(errno);
		return std::nullopt;
	}
	if (0 != ::ioctl(fd.get(), TUNSETIFF, &request))
	{
		error = "can't open TUN device " + options.name + ": " + std::strerror(errno);
		return std::nullopt;
	}
	return Tun{ std::move(fd), request.ifr_name };
}

Err enable_tun_offload(int fd, std::string& error)
{
	const unsigned long tcp = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;

	// The kernel takes the two UDP flags only together.
	if (0 == ::ioctl(fd, TUNSETOFFLOAD, tcp | TUN_F_USO4 | TUN_F_USO6))
	{
		return Err::ok;
	}
	const std::string reason = std::strerror(errno);

	if (0 != ::ioctl(fd, TUNSETOFFLOAD, tcp))
	{
		error = std::string("can't turn on TUN offloads: ") + std::strerror(errno);
		return Err::io;
	}
	error = "no UDP offloads, they need Linux 6.2 or later: " + reason;
	return Err::ok;
}

} // namespace vpn::os
