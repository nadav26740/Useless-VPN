// Root tests of tun, netlink, sysctl, nft and the privilege drop. Each test runs in a child process
// with its own empty network namespace, so nothing here can touch the machine's real network.

#include "netns_util.hpp"
#include "tcp_util.hpp"
#include "test_main.hpp"
#include "vpn/offload.hpp"
#include "vpn/os/netlink.hpp"
#include "vpn/os/nft.hpp"
#include "vpn/os/privilege.hpp"
#include "vpn/os/sysctl.hpp"
#include "vpn/os/tun.hpp"
#include "vpn/os/tun_io.hpp"
#include "vpn/os/udp_io.hpp"

#include <arpa/inet.h>
#include <cstring>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace vpn;
using namespace vpn::os;
using netlink::Route;
using test::in_private_network;
using test::ok;

namespace
{

Tun open_or_fail(const TunOptions& options)
{
	std::string error;
	std::optional<Tun> tun = open_tun(options, error);

	ok(tun ? Err::ok : Err::io, error);
	return std::move(*tun);
}

/** @brief Opens a TUN device and brings it up. */
Tun open_and_bring_up(const std::string& name)
{
	std::string error;
	Tun tun = open_or_fail({ .name = name });

	ok(netlink::set_link_up(name, 1400, error), error);
	return tun;
}

/** @brief Tells whether an address belongs to this network namespace: only then can it be bound. */
bool is_local(const char* address)
{
	sockaddr_in ipv4 = {};
	sockaddr_in6 ipv6 = {};

	ipv4.sin_family = AF_INET;
	ipv6.sin6_family = AF_INET6;
	if (1 == ::inet_pton(AF_INET, address, &ipv4.sin_addr))
	{
		const UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
		return 0 == ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&ipv4), sizeof(ipv4));
	}
	ASSERT_EQ(1, ::inet_pton(AF_INET6, address, &ipv6.sin6_addr));
	const UniqueFd fd(::socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	return 0 == ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&ipv6), sizeof(ipv6));
}

/** @brief Two routes that can't coexist: each one can only be added once the other is gone. */
void check_route_pair(const Route& a, const Route& b)
{
	std::string error;

	ok(netlink::add_route(a, error), error);
	ok(netlink::add_route(a, error), error);
	ASSERT_EQ(Err::io, netlink::add_route(b, error));
	ok(netlink::delete_route(b, error), error);
	ASSERT_EQ(Err::io, netlink::add_route(b, error)); // Deleting b must not have deleted a.
	ok(netlink::delete_route(a, error), error);
	ok(netlink::delete_route(a, error), error);
	ok(netlink::add_route(b, error), error);
	ok(netlink::delete_route(a, error), error);
	ASSERT_EQ(Err::io, netlink::add_route(a, error));
	ok(netlink::delete_route(b, error), error);
}

/** @brief Turns IPv6 on in this namespace. @return false when the kernel has no IPv6. */
bool enable_ipv6()
{
	const Sysctl sysctl;
	std::string value;
	std::string error;

	if (Err::ok != sysctl.read("net/ipv6/conf/all/disable_ipv6", value, error))
	{
		std::cerr << "  IPv6 part left out: " << error << "\n";
		return false;
	}
	ok(sysctl.write("net/ipv6/conf/default/disable_ipv6", "0", error), error);
	ok(sysctl.write("net/ipv6/conf/all/disable_ipv6", "0", error), error);
	return true;
}

void tun_queues()
{
	std::string error;
	const Tun first = open_or_fail({ .name = "vpnt0", .multi_queue = true, .exclusive = true });
	const Tun second = open_or_fail({ .name = "vpnt0", .multi_queue = true });
	const Tun numbered = open_or_fail({ .name = "other%d" });

	ASSERT_EQ(std::string("vpnt0"), first.name);
	ASSERT_EQ(std::string("vpnt0"), second.name);
	ASSERT_EQ(std::string("other0"), numbered.name);
	ASSERT_TRUE(0 != (::fcntl(first.fd.get(), F_GETFL) & O_NONBLOCK));
	ASSERT_TRUE(0 != (::fcntl(first.fd.get(), F_GETFD) & FD_CLOEXEC));
	ASSERT_TRUE(!open_tun({ .name = "vpnt0", .multi_queue = true, .exclusive = true }, error));
	ASSERT_EQ(std::string("can't open TUN device vpnt0: Device or resource busy"), error);
	ASSERT_TRUE(!open_tun({ .name = "vpnt0" }, error));
}

/** @return A bound UDP socket on an address of this namespace. Reads wait at most a second. */
UniqueFd udp_on(const char* ip, std::uint16_t port)
{
	UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	sockaddr_in address = {};
	const timeval second{ 1, 0 };

	address.sin_family = AF_INET;
	address.sin_port = htons(port);
	ASSERT_EQ(1, ::inet_pton(AF_INET, ip, &address.sin_addr));
	ASSERT_EQ(0, ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	ASSERT_EQ(0, ::setsockopt(fd.get(), SOL_SOCKET, SO_RCVTIMEO, &second, sizeof(second)));
	return fd;
}

/** @brief The kernel takes joined datagrams apart for a socket, and reads out a UDP super-packet. */
void udp_offloads(int queue, int other_queue)
{
	constexpr std::size_t PAYLOAD = 500;
	std::string error;
	ok(netlink::add_address("vpnt1", "8.8.8.8/32", error), error);
	ok(netlink::add_route({ .destination = "10.8.0.2/32", .interface = "vpnt1" }, error), error);
	const UniqueFd socket = udp_on("8.8.8.8", 443);

	// 10.8.0.2:40000 -> 8.8.8.8:443, three datagrams in one write.
	offload::Coalescer coalescer;
	for (std::uint16_t i = 0; 3 > i; ++i)
	{
		ASSERT_TRUE(coalescer.add(test::udp::datagram({ .id = static_cast<std::uint16_t>(7 + i),
		                                                .payload = PAYLOAD,
		                                                .fill = static_cast<std::uint8_t>(i) })));
	}
	const std::span<const std::uint8_t> joined = coalescer.finish();
	ASSERT_EQ(static_cast<ssize_t>(joined.size()), ::write(queue, joined.data(), joined.size()));
	std::array<std::uint8_t, 4096> data{};
	for (std::uint8_t i = 0; 3 > i; ++i)
	{
		ASSERT_EQ(static_cast<ssize_t>(PAYLOAD), ::recv(socket.get(), data.data(), data.size(), 0));
		ASSERT_EQ(i, data[0]);
	}

	// The other way: one send with UDP_SEGMENT comes out of the queue as one super-packet.
	UdpSender sender(true);
	sockaddr_in peer = {};
	peer.sin_family = AF_INET;
	peer.sin_port = htons(40000);
	ASSERT_EQ(1, ::inet_pton(AF_INET, "10.8.0.2", &peer.sin_addr));
	const std::array<std::uint8_t, PAYLOAD> payload{};
	const std::array<OutDatagram, 3> out{ { { payload, &peer }, { payload, &peer }, { payload, &peer } } };
	ASSERT_EQ(0U, sender.send(socket.get(), out));

	BufferPool pool(16);
	std::vector<std::size_t> sizes;
	TunReader reader(pool, true,
	                 [&sizes](BufferPtr packet)
	                 {
		                 if (PAYLOAD + 28 == packet->data().size()) // not the kernel's own packets
		                 {
			                 ASSERT_TRUE(offload::checksums_valid(packet->data()));
			                 sizes.push_back(packet->data().size());
		                 }
		                 return true;
	                 });
	ASSERT_EQ(Err::ok, reader.read_burst(queue)); // the kernel chooses the queue
	ASSERT_EQ(Err::ok, reader.read_burst(other_queue));
	ASSERT_EQ(3U, sizes.size());
	ASSERT_EQ(0U, reader.dropped());
}

/** The kernel takes the virtio-net headers that ClientReceiver writes. */
void tun_offloads()
{
	std::string error;
	const Tun queue =
	    open_or_fail({ .name = "vpnt1", .multi_queue = true, .exclusive = true, .vnet_header = true });

	ok(enable_tun_offload(queue.fd.get(), error), error);
	const bool udp = error.empty();
	const Tun second =
	    open_or_fail({ .name = "vpnt1", .multi_queue = true, .vnet_header = true });
	ok(netlink::set_link_up("vpnt1", 1400, error), error);

	// Three segments joined into one write, and one segment alone after an empty header.
	offload::Coalescer coalescer;
	for (std::uint32_t i = 0; 3 > i; ++i)
	{
		ASSERT_TRUE(coalescer.add(test::tcp::segment(
		    { .sequence = 1000 + i * 1000, .id = static_cast<std::uint16_t>(7 + i) })));
	}
	const std::span<const std::uint8_t> joined = coalescer.finish();
	ASSERT_EQ(static_cast<ssize_t>(joined.size()),
	          ::write(queue.fd.get(), joined.data(), joined.size()));

	std::array<std::uint8_t, offload::VNET_HEADER_SIZE> none{};
	std::vector<std::uint8_t> alone = test::tcp::segment({});
	std::array<iovec, 2> parts{ { { none.data(), none.size() }, { alone.data(), alone.size() } } };
	ASSERT_EQ(static_cast<ssize_t>(none.size() + alone.size()),
	          ::writev(second.fd.get(), parts.data(), static_cast<int>(parts.size())));
	if (!udp)
	{
		std::cerr << "  UDP part left out: " << error << "\n";
		return;
	}
	udp_offloads(queue.fd.get(), second.fd.get());
}

void links()
{
	std::string error;
	unsigned index = 0;
	struct ifreq request = {};
	const Tun tun = open_and_bring_up("vpnt0");
	const UniqueFd any_socket(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));

	tun.name.copy(request.ifr_name, IFNAMSIZ - 1);
	ASSERT_EQ(0, ::ioctl(any_socket.get(), SIOCGIFMTU, &request));
	ASSERT_EQ(1400, request.ifr_mtu);
	ASSERT_EQ(0, ::ioctl(any_socket.get(), SIOCGIFFLAGS, &request));
	ASSERT_TRUE(0 != (request.ifr_flags & IFF_UP));
	ok(netlink::delete_link("vpnt0", error), error);
	ASSERT_EQ(Err::io, netlink::link_index("vpnt0", index, error));
	ok(netlink::delete_link("vpnt0", error), error);
}

void addresses()
{
	std::string error;
	const Tun tun = open_and_bring_up("vpnt0");
	std::vector<std::pair<std::string, std::string>> cases = { { "10.8.0.2", "/24" } };

	if (enable_ipv6())
	{
		cases.emplace_back("fd00:8::2", "/64");
	}
	for (const auto& [address, prefix] : cases)
	{
		ASSERT_TRUE(!is_local(address.c_str()));
		ok(netlink::add_address("vpnt0", address + prefix, error), error);
		ok(netlink::add_address("vpnt0", address + prefix, error), error);
		ASSERT_TRUE(is_local(address.c_str()));
		ok(netlink::delete_address("vpnt0", address + prefix, error), error);
		ok(netlink::delete_address("vpnt0", address + prefix, error), error);
		ASSERT_TRUE(!is_local(address.c_str()));
	}
}

void routes()
{
	std::string error;
	const Tun a = open_and_bring_up("vpnt0");
	const Tun b = open_and_bring_up("vpnt1");

	ok(netlink::add_address("vpnt0", "10.8.0.2/24", error), error);
	check_route_pair({ .destination = "0.0.0.0/1", .interface = "vpnt0" },
	                 { .destination = "0.0.0.0/1", .interface = "vpnt1" });
	check_route_pair({ .destination = "128.0.0.0/1", .interface = "vpnt0" },
	                 { .destination = "128.0.0.0/1", .unreachable = true });
	check_route_pair(
	    { .destination = "203.0.113.10/32", .gateway = "10.8.0.1", .interface = "vpnt0" },
	    { .destination = "203.0.113.10/32", .gateway = "10.8.0.9" });
	Route outside{ .destination = "203.0.113.10/32", .gateway = "198.51.100.1" };
	ASSERT_EQ(Err::io, netlink::add_route(outside, error));
	ASSERT_TRUE(error.ends_with("(Nexthop has invalid gateway)"));
	outside.interface = "vpnt0";
	ok(netlink::add_route(outside, error), error);
	ok(netlink::add_route(outside, error), error);
	// Not the same route, although the kernel's own matching would accept it.
	ok(netlink::delete_route({ .destination = "203.0.113.10/32", .interface = "vpnt0" }, error),
	   error);
	ASSERT_EQ(Err::io, netlink::add_route(
	                       { .destination = "203.0.113.10/32", .interface = "vpnt0" }, error));
	if (enable_ipv6())
	{
		check_route_pair({ .destination = "::/1", .unreachable = true },
		                 { .destination = "::/1", .interface = "vpnt0" });
		check_route_pair({ .destination = "8000::/1", .interface = "vpnt0" },
		                 { .destination = "8000::/1", .interface = "vpnt1" });
	}
}

void default_routes()
{
	std::string error;
	Route found;
	const Tun tun = open_and_bring_up("vpnt0");
	const Route direct{ .destination = "0.0.0.0/0", .interface = "vpnt0" };
	const Route via_gateway{ .destination = "0.0.0.0/0", .gateway = "10.8.0.1" };

	ok(netlink::add_address("vpnt0", "10.8.0.2/24", error), error);
	ASSERT_EQ(Err::io, netlink::default_route(found, error));
	ASSERT_EQ(std::string("no IPv4 default route"), error);
	ok(netlink::add_route(direct, error), error);
	ok(netlink::default_route(found, error), error);
	ASSERT_EQ(std::string("vpnt0"), found.interface);
	ASSERT_EQ(std::string(), found.gateway);
	ok(netlink::delete_route(direct, error), error);
	ok(netlink::add_route(via_gateway, error), error);
	ok(netlink::default_route(found, error), error);
	ASSERT_EQ(std::string("vpnt0"), found.interface);
	ASSERT_EQ(std::string("10.8.0.1"), found.gateway);
}

void firewall()
{
	std::string error;
	std::vector<std::string> chains;
	const std::string forward_drop =
	    " {\nchain forward {\ntype filter hook forward priority 0; policy drop;\n}\n}\n";

	ok(nft::find_forward_drops("own", chains, error), error);
	ASSERT_TRUE(chains.empty());
	ok(nft::run("table inet own" + forward_drop + "table ip other" + forward_drop, error), error);
	ok(nft::find_forward_drops("own", chains, error), error);
	ASSERT_EQ(1, chains.size());
	ASSERT_EQ(std::string("ip other forward"), chains[0]);
	ok(nft::delete_table("own", error), error);
	ok(nft::delete_table("own", error), error);
	ASSERT_EQ(Err::io, nft::run("delete table inet own\n", error));

	// The second command fails, so the first one must not take effect either.
	ASSERT_EQ(Err::io, nft::run("add table inet half\ndelete table inet absent\n", error));
	ASSERT_TRUE(!error.empty());
	ASSERT_EQ(Err::io, nft::run("delete table inet half\n", error));
}

void privilege_drop()
{
	const Sysctl sysctl;
	std::string error;
	std::string value;
	sockaddr_in address = {};
	const Tun tun = open_or_fail({ .name = "vpnt0" });

	ok(drop_privileges("nobody", error), error);
	ASSERT_TRUE(0 != ::getuid() && 0 != ::geteuid() && 0 != ::getgid() && 0 != ::getegid());
	ASSERT_EQ(1, ::getgroups(0, nullptr));
	ASSERT_TRUE(0 != ::setuid(0));
	ASSERT_EQ(-1, ::open("/etc/shadow", O_RDONLY | O_CLOEXEC));

	// What the server still has to do after the drop.
	ASSERT_TRUE(has_net_admin());
	address.sin_family = AF_INET;
	address.sin_port = htons(443);
	const UniqueFd listener(::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0));
	ASSERT_EQ(0,
	          ::bind(listener.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address)));
	ok(sysctl.write("net/ipv4/ip_forward", "1", error), error);
	ok(sysctl.read("net/ipv4/ip_forward", value, error), error);
	ASSERT_EQ(std::string("1"), value);
	ok(nft::run("add table inet own\n", error), error);
	ok(nft::delete_table("own", error), error);
	ok(netlink::delete_link("vpnt0", error), error);
}

} // namespace

TEST(tun_queues)
{
	in_private_network(tun_queues);
}

TEST(tun_offloads)
{
	in_private_network(tun_offloads);
}

TEST(links)
{
	in_private_network(links);
}

TEST(addresses)
{
	in_private_network(addresses);
}

TEST(routes)
{
	in_private_network(routes);
}

TEST(default_routes)
{
	in_private_network(default_routes);
}

TEST(firewall)
{
	in_private_network(firewall);
}

TEST(privilege_drop)
{
	in_private_network(privilege_drop);
}
