#include "vpn/client/route.hpp"

#include <array>
#include <net/if.h>
#include <unistd.h>

namespace vpn::client
{

Err NetlinkRoutes::default_route(os::netlink::Route& route, std::string& error)
{
	return os::netlink::default_route(route, error);
}

Err NetlinkRoutes::add_route(const os::netlink::Route& route, std::string& error)
{
	return os::netlink::add_route(route, error);
}

Err NetlinkRoutes::delete_route(const os::netlink::Route& route, std::string& error)
{
	return os::netlink::delete_route(route, error);
}

Err NetlinkRoutes::index_of(const std::string& interface, unsigned& index, std::string& error)
{
	return os::netlink::link_index(interface, index, error);
}

Err NetlinkRoutes::name_of(unsigned index, std::string& interface, std::string& error)
{
	std::array<char, IF_NAMESIZE> name{};

	if (nullptr == ::if_indextoname(index, name.data()))
	{
		error = "no interface with index " + std::to_string(index);
		return Err::io;
	}
	interface = name.data();
	return Err::ok;
}

bool NetlinkRoutes::host_has_ipv6()
{
	// The file lists the IPv6 addresses. It is missing when the kernel has no IPv6.
	return 0 == ::access("/proc/net/if_inet6", R_OK);
}

} // namespace vpn::client
