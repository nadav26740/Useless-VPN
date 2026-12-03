#include "test_main.hpp"
#include "vpn/os/netlink.hpp"
#include "vpn/os/privilege.hpp"

#include <linux/rtnetlink.h>
#include <sys/socket.h>

using namespace vpn;
using namespace vpn::os;
using netlink::Route;
using netlink::wire::RouteEntry;

namespace
{

/** @brief Builds a request and reads it back. */
RouteEntry round_trip(std::uint16_t type, const Route& route, unsigned interface)
{
	const std::vector<std::uint8_t> request = netlink::wire::encode_route(type, route, interface);
	const auto* const message = reinterpret_cast<const nlmsghdr*>(request.data());

	ASSERT_TRUE(!request.empty());
	const auto entry = netlink::wire::decode_route(message);
	ASSERT_TRUE(entry.has_value());
	return *entry;
}

/** @brief The rtmsg of a request. */
const rtmsg* body_of(const std::vector<std::uint8_t>& request)
{
	return reinterpret_cast<const rtmsg*>(request.data() + NLMSG_HDRLEN);
}

} // namespace

TEST(route_via_gateway)
{
	const Route route{ .destination = "203.0.113.10/32", .gateway = "192.168.1.1" };
	RouteEntry wanted;

	wanted.family = AF_INET;
	wanted.prefix = 32;
	wanted.type = RTN_UNICAST;
	wanted.table = RT_TABLE_MAIN;
	wanted.interface = 7;
	wanted.destination = { 203, 0, 113, 10 };
	wanted.gateway = { 192, 168, 1, 1 };
	ASSERT_TRUE(wanted == round_trip(RTM_NEWROUTE, route, 7));
	ASSERT_TRUE(wanted == round_trip(RTM_DELROUTE, route, 7));
}

TEST(route_via_device)
{
	const Route ipv4{ .destination = "128.0.0.0/1" };
	const auto request = netlink::wire::encode_route(RTM_NEWROUTE, ipv4, 3);
	const RouteEntry ipv6 = round_trip(RTM_NEWROUTE, { .destination = "8000::/1" }, 3);

	ASSERT_EQ(RT_SCOPE_LINK, body_of(request)->rtm_scope);
	ASSERT_EQ(1, body_of(request)->rtm_dst_len);
	ASSERT_EQ(AF_INET6, ipv6.family);
	ASSERT_EQ(1, ipv6.prefix);
	ASSERT_EQ(0x80, ipv6.destination[0]);
	ASSERT_EQ(3, ipv6.interface);
}

TEST(unreachable_route)
{
	const Route ipv4{ .destination = "0.0.0.0/1", .unreachable = true };
	const Route ipv6{ .destination = "::/1", .unreachable = true };

	ASSERT_EQ(RTN_UNREACHABLE, round_trip(RTM_NEWROUTE, ipv4, 0).type);
	ASSERT_EQ(RTN_UNREACHABLE, round_trip(RTM_DELROUTE, ipv6, 0).type);
	ASSERT_EQ(1, round_trip(RTM_NEWROUTE, ipv6, 0).metric);
}

TEST(invalid_routes)
{
	std::string error;

	for (const Route& route : {
	         Route{ .destination = "" },
	         Route{ .destination = "10.0.0.0/8" },
	         Route{ .destination = "10.0.0.0/33", .unreachable = true },
	         Route{ .destination = "10.0.0.0/", .unreachable = true },
	         Route{ .destination = "10.0.0.0/8x", .unreachable = true },
	         Route{ .destination = "10.0.0/8", .unreachable = true },
	         Route{ .destination = "::/129", .unreachable = true },
	         Route{ .destination = "10.0.0.1/8", .unreachable = true },
	         Route{ .destination = "fd00::1/64", .unreachable = true },
	         Route{ .destination = "10.0.0.0/8", .gateway = "10.0.0.1/24" },
	         Route{ .destination = "10.0.0.0/8", .gateway = "10.0.0.1", .unreachable = true },
	         Route{ .destination = "10.0.0.0/8", .gateway = "fe80::1" },
	         Route{ .destination = "10.0.0.0/8", .gateway = "nonsense" },
	     })
	{
		error.clear();
		EXPECT_EQ(Err::invalid, netlink::add_route(route, error));
		EXPECT_EQ("invalid route to " + route.destination, error);
		EXPECT_EQ(Err::invalid, netlink::delete_route(route, error));
	}
}

TEST(decode_ignores_other_messages)
{
	nlmsghdr message = {};

	message.nlmsg_len = sizeof(message);
	message.nlmsg_type = RTM_NEWLINK;
	ASSERT_TRUE(!netlink::wire::decode_route(&message).has_value());
	message.nlmsg_type = RTM_NEWROUTE; // But too short.
	ASSERT_TRUE(!netlink::wire::decode_route(&message).has_value());
}

TEST(invalid_addresses)
{
	std::string error;

	ASSERT_EQ(Err::invalid, netlink::add_address("lo", "10.8.0.300/24", error));
	ASSERT_EQ(std::string("invalid address: 10.8.0.300/24"), error);
	ASSERT_EQ(Err::invalid, netlink::delete_address("lo", "fd00::g/64", error));
}

TEST(missing_interface)
{
	const std::string name = "no-such-if";
	const Route route{ .destination = "0.0.0.0/1", .interface = name };
	std::string error;
	unsigned index = 0;

	ASSERT_EQ(Err::ok, netlink::delete_link(name, error));
	ASSERT_EQ(Err::ok, netlink::delete_address(name, "10.8.0.2/24", error));
	ASSERT_EQ(Err::ok, netlink::delete_route(route, error));
	ASSERT_EQ(std::string(), error);
	ASSERT_EQ(Err::io, netlink::link_index(name, index, error));
	ASSERT_EQ(std::string("can't find interface no-such-if: No such device"), error);
	ASSERT_EQ(Err::io, netlink::set_link_up(name, 1400, error));
	ASSERT_EQ(Err::io, netlink::add_address(name, "10.8.0.2/24", error));
	ASSERT_EQ(Err::io, netlink::add_route(route, error));
}

TEST(reads_the_real_default_route)
{
	Route route;
	std::string error;
	unsigned index = 0;

	ASSERT_EQ(Err::ok, netlink::link_index("lo", index, error));
	ASSERT_EQ(1, index);
	if (Err::ok != netlink::default_route(route, error))
	{
		ASSERT_EQ(std::string("no IPv4 default route"), error);
		SKIP(error);
	}
	ASSERT_EQ(std::string("0.0.0.0/0"), route.destination);
	ASSERT_EQ(Err::ok, netlink::link_index(route.interface, index, error));
}

TEST(kernel_errors_are_readable)
{
	const Route route{ .destination = "192.0.2.0/24", .interface = "lo" };
	std::string error;

	if (has_net_admin())
	{
		SKIP("would change the real network");
	}
	ASSERT_EQ(Err::io, netlink::add_route(route, error));
	ASSERT_EQ(std::string("can't add route to 192.0.2.0/24: Operation not permitted"), error);
	ASSERT_EQ(Err::io, netlink::add_address("lo", "192.0.2.1/32", error));
	ASSERT_EQ(Err::io, netlink::set_link_up("lo", 65536, error));
}
