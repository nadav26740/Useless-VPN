/**
 * @file netlink.hpp
 * @brief Network links, addresses and routes through the kernel's rtnetlink interface.
 *
 * Adding something that exists in the same form succeeds, and so does deleting something that
 * doesn't exist. Changes need CAP_NET_ADMIN. On failure, every function puts a readable message in
 * error and returns Err::invalid for bad text, or Err::io when the kernel refuses.
 */
#ifndef VPN_OS_NETLINK_HPP
#define VPN_OS_NETLINK_HPP

#include "vpn/error.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct nlmsghdr;

namespace vpn::os::netlink
{

/**
 * A route of the main table. Give a gateway, an interface or both, or only unreachable. With both,
 * the gateway may be outside the interface's subnet, as some cloud providers have it.
 */
struct Route
{
	std::string destination; /**< IPv4 or IPv6 network, e.g. "0.0.0.0/1" or "203.0.113.10/32". */
	std::string gateway{};
	std::string interface{};
	bool unreachable = false; /**< Packets fail at once instead of leaving the machine. */
};

/**
 * @brief Finds the index of an interface.
 * @param interface Name.
 * @param index Receives the index.
 * @param error See the top of the file.
 * @return Err::ok or Err::io.
 */
Err link_index(const std::string& interface, unsigned& index, std::string& error);

/**
 * @brief Sets the MTU of an interface and brings it up.
 * @param interface Name.
 * @param mtu Largest packet in bytes.
 * @param error See the top of the file.
 * @return Err::ok or Err::io.
 */
Err set_link_up(const std::string& interface, std::uint32_t mtu, std::string& error);

/**
 * @brief Deletes an interface.
 * @param interface Name.
 * @param error See the top of the file.
 * @return Err::ok or Err::io.
 */
Err delete_link(const std::string& interface, std::string& error);

/**
 * @brief Adds an address to an interface.
 * @param interface Name.
 * @param address IPv4 or IPv6 address and prefix length, e.g. "10.8.0.2/24". An IPv6 address that
 *        exists with another prefix length counts as the same one and keeps its length.
 * @param error See the top of the file.
 * @return Err::ok, Err::invalid or Err::io.
 */
Err add_address(const std::string& interface, const std::string& address, std::string& error);

/**
 * @brief Removes an address from an interface.
 * @param interface Name.
 * @param address The address and prefix length given to add_address().
 * @param error See the top of the file.
 * @return Err::ok, Err::invalid or Err::io.
 */
Err delete_address(const std::string& interface, const std::string& address, std::string& error);

/**
 * @brief Adds a route with the best metric, so it wins over others to the same destination.
 * @param route Route.
 * @param error See the top of the file.
 * @return Err::ok, Err::invalid, or Err::io, also when a different route has the same metric.
 */
Err add_route(const Route& route, std::string& error);

/**
 * @brief Deletes a route, but never a different route to the same destination.
 * @param route The route given to add_route().
 * @param error See the top of the file.
 * @return Err::ok, Err::invalid or Err::io.
 */
Err delete_route(const Route& route, std::string& error);

/**
 * @brief Reads the preferred IPv4 default route. Multipath routes and IPv6 gateways are
 *        ignored.
 * @param route Receives the interface, and the gateway if there is one. Change its destination to
 *        build a route that takes the same way.
 * @param error See the top of the file.
 * @return Err::ok, or Err::io, also when there is no default route.
 */
Err default_route(Route& route, std::string& error);

/** The message format. Other modules don't need it: it's here so that tests can check it. */
namespace wire
{

/** The fields of a route message that tell two routes apart. */
struct RouteEntry
{
	std::uint8_t family = 0;
	std::uint8_t prefix = 0;
	std::uint8_t type = 0;
	std::uint32_t table = 0;
	std::uint32_t interface = 0;
	std::uint32_t metric = 0;
	std::array<std::uint8_t, 16> destination{};
	std::array<std::uint8_t, 16> gateway{};
	bool foreign_gateway = false; /**< An IPv4 route with an IPv6 gateway. */

	bool operator==(const RouteEntry&) const = default;
};

/**
 * @brief Builds a request that adds or deletes a route.
 * @param type RTM_NEWROUTE or RTM_DELROUTE.
 * @param route Route.
 * @param interface Index of route.interface, or 0 without one.
 * @return The message, or an empty vector when the route is invalid.
 */
std::vector<std::uint8_t> encode_route(std::uint16_t type, const Route& route, unsigned interface);

/**
 * @brief Reads a route message.
 * @param message Any rtnetlink message.
 * @return The route, or nothing when the message isn't about one.
 */
std::optional<RouteEntry> decode_route(const nlmsghdr* message);

} // namespace wire

} // namespace vpn::os::netlink

#endif // VPN_OS_NETLINK_HPP
