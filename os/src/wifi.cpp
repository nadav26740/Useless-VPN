#include "vpn/os/wifi.hpp"

#include <filesystem>
#include <ifaddrs.h>
#include <memory>
#include <netinet/in.h>
#include <sys/socket.h>
#include <system_error>

namespace vpn::os
{

std::string interface_of(int fd)
{
	struct Freer
	{
		void operator()(ifaddrs* list) const noexcept
		{
			::freeifaddrs(list);
		}
	};
	sockaddr_in own{};
	socklen_t size = sizeof(own);
	ifaddrs* found = nullptr;

	if (0 != ::getsockname(fd, reinterpret_cast<sockaddr*>(&own), &size) ||
	    AF_INET != own.sin_family || 0 != ::getifaddrs(&found))
	{
		return {};
	}
	const std::unique_ptr<ifaddrs, Freer> list(found);

	for (const ifaddrs* entry = list.get(); nullptr != entry; entry = entry->ifa_next)
	{
		if (nullptr != entry->ifa_addr && AF_INET == entry->ifa_addr->sa_family &&
		    own.sin_addr.s_addr ==
		        reinterpret_cast<const sockaddr_in*>(entry->ifa_addr)->sin_addr.s_addr)
		{
			return entry->ifa_name;
		}
	}
	return {};
}

bool is_wifi(const std::string& interface, const std::string& sysfs)
{
	const std::filesystem::path directory = std::filesystem::path(sysfs) / interface;
	std::error_code ignored;

	// phy80211: every driver of today. wireless: only with the kernel's old Wi-Fi interface.
	return !interface.empty() && (std::filesystem::exists(directory / "phy80211", ignored) ||
	                              std::filesystem::exists(directory / "wireless", ignored));
}

} // namespace vpn::os
