// NetworkSetup with the real kernel: tun0, routes, the kill switch and DNS (on temporary files).
// Every test runs in its own network namespace, so the machine's network is never touched.

#include "netns_util.hpp"
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/client/network_setup.hpp"
#include "vpn/os/nft.hpp"
#include "vpn/os/tun.hpp"
#include "vpn/unique_fd.hpp"

#include <arpa/inet.h>
#include <array>
#include <memory>
#include <netinet/in.h>
#include <sys/socket.h>

using namespace vpn;
using namespace vpn::client;
using os::netlink::Route;
using test::in_private_network;
using test::ok;

namespace
{

constexpr std::string_view ORIGINAL_DNS = "nameserver 192.168.50.1\n";

/** @brief The source address the kernel picks for a destination, or "" when it has no route. */
std::string source_for(const char* destination)
{
	sockaddr_storage peer = {};
	sockaddr_storage local = {};
	socklen_t size = sizeof(local);
	auto* const ipv4 = reinterpret_cast<sockaddr_in*>(&peer);
	auto* const ipv6 = reinterpret_cast<sockaddr_in6*>(&peer);
	std::array<char, INET6_ADDRSTRLEN> text{};

	if (1 == ::inet_pton(AF_INET, destination, &ipv4->sin_addr))
	{
		ipv4->sin_family = AF_INET;
		ipv4->sin_port = htons(9);
	}
	else
	{
		ASSERT_EQ(1, ::inet_pton(AF_INET6, destination, &ipv6->sin6_addr));
		ipv6->sin6_family = AF_INET6;
		ipv6->sin6_port = htons(9);
	}
	const UniqueFd fd(::socket(peer.ss_family, SOCK_DGRAM | SOCK_CLOEXEC, 0));
	const socklen_t peer_size = (AF_INET == peer.ss_family) ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);

	if (0 != ::connect(fd.get(), reinterpret_cast<const sockaddr*>(&peer), peer_size) ||
	    0 != ::getsockname(fd.get(), reinterpret_cast<sockaddr*>(&local), &size))
	{
		return {};
	}
	const void* const address = (AF_INET == local.ss_family)
	                                ? static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(&local)->sin_addr)
	                                : static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(&local)->sin6_addr);
	(void)::inet_ntop(local.ss_family, address, text.data(), text.size());
	return text.data();
}

/** @brief Whether the kill switch's table is there. */
bool kill_switch_on()
{
	std::string error;

	return Err::ok == os::nft::run("list table inet " + std::string(KILL_SWITCH_TABLE), error);
}

/** The namespace's "internet": uplink0 with a default route through 192.168.50.1. */
os::Tun make_uplink()
{
	std::string error;
	std::optional<os::Tun> uplink = os::open_tun({ .name = "uplink0" }, error);

	ok(uplink ? Err::ok : Err::io, error);
	ok(os::netlink::set_link_up("uplink0", 1500, error), error);
	ok(os::netlink::add_address("uplink0", "192.168.50.2/24", error), error);
	ok(os::netlink::add_route({ "0.0.0.0/0", "192.168.50.1", "uplink0" }, error), error);
	return std::move(*uplink);
}

/** The real parts, on temporary DNS and state files. */
struct Client
{
	test::TempDir& dir;
	LinuxTun tun;
	NetlinkRoutes routes;
	ResolvConfDns dns{ dir.file("resolv.conf"), dir.file("resolv.conf.bak") };
	NftKillSwitch kill_switch;
	os::StateFile state{ dir.file("state") };
	NetworkSetup setup{ { tun, routes, dns, kill_switch }, state };

	explicit Client(test::TempDir& folder) : dir(folder)
	{
	}
};

Settings settings()
{
	Settings made;

	made.server_ip = { 203, 0, 113, 10 };
	made.kill_switch = true;
	return made;
}

TunConfig config(bool ipv6)
{
	TunConfig made;

	made.tun_ip = { 10, 8, 0, 5 };
	made.mtu = 1400;
	made.dns = { { 10, 8, 0, 1 } };
	if (ipv6)
	{
		made.tun_ip6 = TunIp6{ { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 }, 64 };
	}
	return made;
}

void setup_and_teardown()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	auto client = std::make_unique<Client>(dir);
	std::string error;

	test::write_text(dir.file("resolv.conf"), std::string(ORIGINAL_DNS));
	ASSERT_TRUE("192.168.50.2" == source_for("1.2.3.4"));

	ok(client->setup.setup(settings(), config(true), error), error);
	ASSERT_TRUE(0 <= client->setup.tun_fd());
	ASSERT_TRUE("10.8.0.5" == source_for("1.2.3.4"));        // def1 through tun0
	ASSERT_TRUE("10.8.0.5" == source_for("200.1.2.3"));
	ASSERT_TRUE("192.168.50.2" == source_for("203.0.113.10")); // the server keeps its way
	ASSERT_TRUE("fd00:8::5" == source_for("2001:db8::1"));
	ASSERT_TRUE(kill_switch_on());
	ASSERT_TRUE(resolv_conf_text(config(true).dns) == test::read_text(dir.file("resolv.conf")));

	ok(client->setup.teardown(false, error), error);
	unsigned index = 0;
	ASSERT_EQ(Err::io, os::netlink::link_index("tun0", index, error));
	ASSERT_TRUE("192.168.50.2" == source_for("1.2.3.4"));
	ASSERT_TRUE(!kill_switch_on());
	ASSERT_TRUE(std::string(ORIGINAL_DNS) == test::read_text(dir.file("resolv.conf")));
	ASSERT_TRUE(client->state.entries().empty());

	// The host route is gone: another one to the server can be added.
	ok(os::netlink::add_route({ "203.0.113.10/32", "192.168.50.3", "uplink0" }, error), error);
}

void ipv6_is_blocked_without_an_address()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	Client client(dir);
	std::string error;

	test::write_text(dir.file("resolv.conf"), std::string(ORIGINAL_DNS));
	ok(os::netlink::add_address("uplink0", "2001:db8:50::2/64", error), error);
	ok(os::netlink::add_route({ "::/0", "", "uplink0" }, error), error);
	ASSERT_TRUE("2001:db8:50::2" == source_for("2001:db8::1"));

	ok(client.setup.setup(settings(), config(false), error), error);
	ASSERT_TRUE(source_for("2001:db8::1").empty()); // unreachable: no leak
	ok(client.setup.teardown(false, error), error);
	ASSERT_TRUE("2001:db8:50::2" == source_for("2001:db8::1"));
}

void a_crash_is_recovered()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	std::string error;
	bool recovered = false;

	test::write_text(dir.file("resolv.conf"), std::string(ORIGINAL_DNS));
	{
		// The process dies: its tun0 descriptor closes, nothing else is undone.
		Client crashed(dir);
		ok(crashed.setup.setup(settings(), config(true), error), error);
	}
	ASSERT_TRUE(kill_switch_on());
	ASSERT_TRUE(std::string(ORIGINAL_DNS) != test::read_text(dir.file("resolv.conf")));

	Client next(dir);
	ok(next.setup.recover(recovered, error), error);
	ASSERT_TRUE(recovered);
	ASSERT_TRUE(!kill_switch_on());
	ASSERT_TRUE(std::string(ORIGINAL_DNS) == test::read_text(dir.file("resolv.conf")));
	ASSERT_TRUE("192.168.50.2" == source_for("1.2.3.4"));
	ok(os::netlink::add_route({ "203.0.113.10/32", "192.168.50.3", "uplink0" }, error), error);
}

void the_kill_switch_survives_a_reconnect()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	Client client(dir);
	std::string error;
	TunConfig next = config(false);

	test::write_text(dir.file("resolv.conf"), std::string(ORIGINAL_DNS));
	ok(client.setup.setup(settings(), config(false), error), error);
	ok(client.setup.teardown(true, error), error);
	ASSERT_TRUE(kill_switch_on());
	ASSERT_TRUE("10.8.0.5" == source_for("1.2.3.4")); // nothing leaks between sessions

	next.tun_ip = { 10, 8, 0, 9 };
	ok(client.setup.setup(settings(), next, error), error);
	ASSERT_TRUE("10.8.0.9" == source_for("1.2.3.4"));
	ok(client.setup.teardown(false, error), error);
	ASSERT_TRUE(!kill_switch_on());
}

} // namespace

TEST(setup_and_teardown)
{
	in_private_network(setup_and_teardown);
}

TEST(ipv6_is_blocked_without_an_address)
{
	in_private_network(ipv6_is_blocked_without_an_address);
}

TEST(a_crash_is_recovered)
{
	in_private_network(a_crash_is_recovered);
}

TEST(the_kill_switch_survives_a_reconnect)
{
	in_private_network(the_kill_switch_survives_a_reconnect);
}
