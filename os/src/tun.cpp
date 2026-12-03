#include "vpn/os/tun.hpp"

#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <sys/ioctl.h>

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

} // namespace vpn::os
