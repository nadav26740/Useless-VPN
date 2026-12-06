// ServerNetworkSetup with the real kernel: vpns0, forwarding and the NAT table. Every test runs in its
// own network namespace, which also has its own net.* sysctls, so the machine is never touched.

#include "netns_util.hpp"
#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/os/nft.hpp"
#include "vpn/os/tun.hpp"
#include "vpn/server/server_network_setup.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

using namespace vpn;
using namespace vpn::server;
using test::in_private_network;
using test::ok;

namespace
{

/** The namespace's "internet": uplink0 with a default route. */
os::Tun make_uplink()
{
	std::string error;
	std::optional<os::Tun> uplink = os::open_tun({ .name = "uplink0" }, error);

	ok(uplink ? Err::ok : Err::io, error);
	ok(os::netlink::set_link_up("uplink0", 1500, error), error);
	ok(os::netlink::add_address("uplink0", "192.0.2.2/24", error), error);
	ok(os::netlink::add_route({ "0.0.0.0/0", "192.0.2.1", "uplink0" }, error), error);
	return std::move(*uplink);
}

std::string sysctl(std::string_view name)
{
	std::string value;
	std::string error;

	ok(os::Sysctl().read(std::string(name), value, error), error);
	return value;
}

bool nat_table_exists()
{
	std::string error;

	return Err::ok == os::nft::run("list table inet " + std::string(NAT_TABLE), error);
}

bool vpns0_exists()
{
	unsigned index = 0;
	std::string error;

	return Err::ok == os::netlink::link_index(std::string(SERVER_TUN_NAME), index, error);
}

/** @brief Whether 10.8.0.1 belongs to this namespace: only then can it be bound. */
bool server_address_is_local()
{
	sockaddr_in address = {};
	const UniqueFd fd(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));

	address.sin_family = AF_INET;
	(void)::inet_pton(AF_INET, "10.8.0.1", &address.sin_addr);
	return 0 == ::bind(fd.get(), reinterpret_cast<const sockaddr*>(&address), sizeof(address));
}

/** The real parts. */
struct Server
{
	test::TempDir& dir;
	LinuxServerLinks links;
	SysctlForwarding forwarding{ os::Sysctl() };
	NftNatTable nat;
	os::StateFile state{ dir.file("state") };
	ServerNetworkSetup setup{ { links, forwarding, nat }, state };

	explicit Server(test::TempDir& folder) : dir(folder)
	{
	}
};

ServerSettings settings()
{
	ServerSettings made;

	made.ipv6_enabled = true;
	return made;
}

void setup_and_teardown()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	Server server(dir);
	std::string error;

	ok(os::Sysctl().write(std::string(IPV4_FORWARD), "0", error), error);
	ok(server.setup.setup(settings(), 2, server::Routing::on, error), error);
	ASSERT_EQ(2U, server.setup.queue_fds().size());
	ASSERT_TRUE("uplink0" == server.setup.egress());
	ASSERT_TRUE(vpns0_exists());
	ASSERT_TRUE(server_address_is_local());
	ASSERT_TRUE("1" == sysctl(IPV4_FORWARD));
	ASSERT_TRUE("1" == sysctl(IPV6_FORWARD));
	ASSERT_TRUE(nat_table_exists());

	ok(server.setup.teardown(error), error);
	ASSERT_TRUE(!vpns0_exists());
	ASSERT_TRUE("0" == sysctl(IPV4_FORWARD));
	ASSERT_TRUE("0" == sysctl(IPV6_FORWARD));
	ASSERT_TRUE(!nat_table_exists());
	ASSERT_TRUE(server.state.entries().empty());
}

void a_crash_is_recovered()
{
	test::TempDir dir;
	const os::Tun uplink = make_uplink();
	std::string error;
	bool recovered = false;

	// A new namespace copies ip_forward from the host: start from a known value.
	ok(os::Sysctl().write(std::string(IPV4_FORWARD), "0", error), error);
	{
		// The process dies: its queues close, nothing else is undone.
		Server crashed(dir);
		ok(crashed.setup.setup(settings(), 3, server::Routing::on, error), error);
	}
	ASSERT_TRUE(!vpns0_exists());
	ASSERT_TRUE(nat_table_exists());
	ASSERT_TRUE("1" == sysctl(IPV4_FORWARD));

	Server next(dir);
	ok(next.setup.recover(recovered, error), error);
	ASSERT_TRUE(recovered);
	ASSERT_TRUE(!nat_table_exists());
	ASSERT_TRUE("0" == sysctl(IPV4_FORWARD));

	// And it can start again.
	ok(next.setup.setup(settings(), 1, server::Routing::on, error), error);
	ok(next.setup.teardown(error), error);
}

void a_second_server_is_refused()
{
	test::TempDir dir;
	test::TempDir other_dir;
	const os::Tun uplink = make_uplink();
	Server first(dir);
	Server second(other_dir);
	std::string error;

	ok(first.setup.setup(settings(), 1, server::Routing::on, error), error);
	ASSERT_EQ(Err::io, second.setup.setup(settings(), 1, server::Routing::on, error)); // vpns0 is taken
	ok(second.setup.teardown(error), error);
	ASSERT_TRUE(vpns0_exists()); // the failed server left the running one's vpns0 alone
	ASSERT_TRUE(server_address_is_local());
	ok(first.setup.teardown(error), error);
	ASSERT_TRUE(!vpns0_exists());
}

} // namespace

TEST(setup_and_teardown)
{
	in_private_network(setup_and_teardown);
}

TEST(a_crash_is_recovered)
{
	in_private_network(a_crash_is_recovered);
}

TEST(a_second_server_is_refused)
{
	in_private_network(a_second_server_is_refused);
}
