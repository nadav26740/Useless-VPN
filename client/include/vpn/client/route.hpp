/**
 * @file route.hpp
 * @brief Routes the client changes (SRD/docs/05-os-integration.md §1, §5).
 */
#ifndef VPN_CLIENT_ROUTE_HPP
#define VPN_CLIENT_ROUTE_HPP

#include "vpn/error.hpp"
#include "vpn/os/netlink.hpp"

#include <string>

namespace vpn::client
{

/** Routes and interfaces. Runs on the main thread. Errors put a readable message in error. */
class IRouteManager
{
public:
	IRouteManager() = default;
	virtual ~IRouteManager() = default;
	IRouteManager(const IRouteManager&) = delete;
	IRouteManager& operator=(const IRouteManager&) = delete;

	/** @brief As os::netlink::default_route(). */
	virtual Err default_route(os::netlink::Route& route, std::string& error) = 0;

	/** @brief As os::netlink::add_route(). Adding a route that exists succeeds. */
	virtual Err add_route(const os::netlink::Route& route, std::string& error) = 0;

	/** @brief As os::netlink::delete_route(). Deleting a missing route succeeds. */
	virtual Err delete_route(const os::netlink::Route& route, std::string& error) = 0;

	/**
	 * @brief Finds an interface's index.
	 * @return Err::ok, or Err::io when there is no such interface.
	 */
	virtual Err index_of(const std::string& interface, unsigned& index, std::string& error) = 0;

	/**
	 * @brief Finds an interface's name.
	 * @return Err::ok, or Err::io when there is no such interface.
	 */
	virtual Err name_of(unsigned index, std::string& interface, std::string& error) = 0;

	/** @return Whether the host has IPv6 at all. */
	[[nodiscard]] virtual bool host_has_ipv6() = 0;
};

/** The kernel's routes, through rtnetlink. */
class NetlinkRoutes final : public IRouteManager
{
public:
	NetlinkRoutes() = default;

	Err default_route(os::netlink::Route& route, std::string& error) override;
	Err add_route(const os::netlink::Route& route, std::string& error) override;
	Err delete_route(const os::netlink::Route& route, std::string& error) override;
	Err index_of(const std::string& interface, unsigned& index, std::string& error) override;
	Err name_of(unsigned index, std::string& interface, std::string& error) override;
	[[nodiscard]] bool host_has_ipv6() override;
};

} // namespace vpn::client

#endif // VPN_CLIENT_ROUTE_HPP
