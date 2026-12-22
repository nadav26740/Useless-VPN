// ServerNetworkSetup against a model of the system: the links and the NAT table are fakes,
// forwarding is the real SysctlForwarding on a temporary folder. The kernel side is tested as root
// in test_server_network_setup_root.cpp.

#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/server/server_network_setup.hpp"

#include <fcntl.h>
#include <filesystem>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

using namespace vpn;
using namespace vpn::server;

namespace
{

/** Links and the NAT table of a pretend machine. */
class FakeSystem final : public IServerLinks, public INatTable
{
public:
	bool link_exists = false;
	bool vnet = false;
	std::size_t queues_open = 0;
	bool up = false;
	std::uint32_t mtu = 0;
	std::set<std::string> addresses;
	std::optional<NatRules> nat;
	bool has_default = true;
	std::vector<std::string> drops;
	std::string fail_on;

	[[nodiscard]] bool pristine() const
	{
		return !link_exists && addresses.empty() && !nat;
	}

	Err open_queues(const std::string& name, std::size_t count, bool vnet_header,
	                std::vector<UniqueFd>& queues, std::string& error) override
	{
		if (failing("open_queues " + name, error) || link_exists)
		{
			return Err::io;
		}
		vnet = vnet_header;
		for (std::size_t i = 0; count > i; ++i)
		{
			queues.emplace_back(::open("/dev/null", O_RDONLY | O_CLOEXEC));
		}
		link_exists = true;
		queues_open = count;
		return Err::ok;
	}

	Err enable_offload(int /*queue*/, std::string& error) override
	{
		if (failing("enable_offload", error))
		{
			link_exists = false; // the caller closes the queues, which deletes the device
			return Err::io;
		}
		return Err::ok;
	}

	Err set_up(const std::string& name, std::uint32_t new_mtu, std::string& error) override
	{
		if (failing("set_up " + name, error) || !link_exists)
		{
			return Err::io;
		}
		up = true;
		mtu = new_mtu;
		return Err::ok;
	}

	Err add_address(const std::string& /*name*/, const std::string& address,
	                std::string& error) override
	{
		if (failing("add_address " + address, error) || !link_exists)
		{
			return Err::io;
		}
		addresses.insert(address);
		return Err::ok;
	}

	Err delete_link(const std::string& name, std::string& error) override
	{
		if (failing("delete_link " + name, error))
		{
			return Err::io;
		}
		gone();
		return Err::ok;
	}

	Err default_route(os::netlink::Route& route, std::string& error) override
	{
		if (!has_default)
		{
			error = "no default route";
			return Err::io;
		}
		route = { "0.0.0.0/0", "192.0.2.1", "eth0" };
		return Err::ok;
	}

	Err install(const NatRules& rules, std::string& error) override
	{
		if (failing("install", error))
		{
			return Err::io;
		}
		nat = rules;
		return Err::ok;
	}

	Err remove(std::string& error) override
	{
		if (failing("remove", error))
		{
			return Err::io;
		}
		nat.reset();
		return Err::ok;
	}

	Err find_forward_drops(std::vector<std::string>& chains, std::string& /*error*/) override
	{
		chains = drops;
		return Err::ok;
	}

	/** @brief What a crash leaves: the kernel deletes vpns0 with its last queue. */
	void gone()
	{
		link_exists = false;
		up = false;
		addresses.clear();
	}

private:
	bool failing(const std::string& operation, std::string& error) const
	{
		if (operation == fail_on)
		{
			error = operation + " failed";
			return true;
		}
		return false;
	}
};

/** A machine with its /proc/sys, state file and a ServerNetworkSetup. */
struct Machine
{
	test::TempDir dir;
	std::string proc = dir.file("sys");
	FakeSystem system;
	SysctlForwarding forwarding{ os::Sysctl(proc) };
	os::StateFile state{ dir.file("state") };
	ServerNetworkSetup setup{ { system, forwarding, system }, state };
	ServerSettings settings;
	std::string error;

	Machine()
	{
		std::filesystem::create_directories(proc + "/net/ipv4");
		std::filesystem::create_directories(proc + "/net/ipv6/conf/all");
		test::write_text(proc + "/net/ipv4/ip_forward", "0\n");
		test::write_text(proc + "/net/ipv6/conf/all/forwarding", "0\n");
		settings.ipv6_enabled = true;
	}

	[[nodiscard]] std::string sysctl(std::string_view name) const
	{
		std::string value;
		std::string ignored;

		EXPECT_EQ(Err::ok, os::Sysctl(proc).read(std::string(name), value, ignored));
		return value;
	}

	[[nodiscard]] std::vector<std::string> recorded() const
	{
		std::vector<std::string> keys;

		for (const os::StateFile::Entry& entry : state.entries())
		{
			keys.push_back(entry.key + "=" + entry.value);
		}
		return keys;
	}

	void expect_clean() const
	{
		EXPECT_TRUE(system.pristine());
		EXPECT_TRUE("0" == sysctl(IPV4_FORWARD));
		EXPECT_TRUE("0" == sysctl(IPV6_FORWARD));
		EXPECT_TRUE(0 != ::access(dir.file("state").c_str(), F_OK));
	}
};

} // namespace

TEST(setup_builds_vpns0_forwarding_and_nat)
{
	Machine m;

	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 3, server::Routing::on, m.error));
	ASSERT_EQ(3U, m.setup.queue_fds().size());
	ASSERT_TRUE(0 <= m.setup.queue_fds()[2]);
	ASSERT_TRUE(m.system.up);
	ASSERT_EQ(proto::DEFAULT_MTU, m.system.mtu);
	ASSERT_TRUE((std::set<std::string>{ "10.8.0.1/24", "fd00:8::1/64" } == m.system.addresses));
	ASSERT_TRUE("1" == m.sysctl(IPV4_FORWARD));
	ASSERT_TRUE("1" == m.sysctl(IPV6_FORWARD));
	ASSERT_TRUE(m.system.nat && "eth0" == m.system.nat->egress && "vpns0" == m.system.nat->tun_name);
	ASSERT_TRUE(m.system.nat->subnet6.has_value());
	ASSERT_TRUE("eth0" == m.setup.egress());
	ASSERT_TRUE((std::vector<std::string>{ "tun_created=vpns0", "ipv4_forward_old=0",
	                                       "ipv6_forward_old=0", "nat_table=useless_vpn_nat" } ==
	             m.recorded()));

	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
	ASSERT_TRUE(m.setup.queue_fds().empty());
	m.expect_clean();
}

TEST(ipv4_only_leaves_ipv6_forwarding_alone)
{
	Machine m;

	m.settings.ipv6_enabled = false;
	m.settings.egress_interface = "ens3";
	test::write_text(m.proc + "/net/ipv4/ip_forward", "1\n");
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 1, server::Routing::on, m.error));
	ASSERT_TRUE("ens3" == m.setup.egress());
	ASSERT_TRUE((std::set<std::string>{ "10.8.0.1/24" } == m.system.addresses));
	ASSERT_TRUE("0" == m.sysctl(IPV6_FORWARD));
	ASSERT_TRUE(!m.system.nat->subnet6);
	ASSERT_TRUE(!m.state.get("network", "ipv6_forward_old"));
	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
	ASSERT_TRUE("1" == m.sysctl(IPV4_FORWARD)); // it was on before
}

TEST(the_egress_interface_must_exist_and_be_safe)
{
	Machine m;

	m.system.has_default = false;
	ASSERT_EQ(Err::io, m.setup.setup(m.settings, 1, server::Routing::on, m.error));
	ASSERT_TRUE(m.state.entries().empty());

	for (const std::string bad : { "eth0\" accept", "a/b", "sixteen_chars_xx", "e th0" })
	{
		m.settings.egress_interface = bad;
		ASSERT_EQ(Err::invalid, m.setup.setup(m.settings, 1, server::Routing::on, m.error));
		ASSERT_TRUE(m.state.entries().empty());
	}
	ASSERT_TRUE(valid_interface_name("enp0s31f6"));
	ASSERT_TRUE(valid_interface_name("br-lan.10"));
	ASSERT_TRUE(!valid_interface_name(""));
}

TEST(a_failed_setup_is_undone)
{
	for (const std::string step : { "open_queues vpns0", "add_address 10.8.0.1/24",
	                                "add_address fd00:8::1/64", "set_up vpns0", "install" })
	{
		Machine m;

		m.system.fail_on = step;
		ASSERT_EQ(Err::io, m.setup.setup(m.settings, 2, server::Routing::on, m.error));
		ASSERT_TRUE(step + " failed" == m.error);
		ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
		m.expect_clean();
	}
}

TEST(a_crash_is_undone_at_the_next_start)
{
	Machine m;
	bool recovered = false;

	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 2, server::Routing::on, m.error));
	m.system.gone(); // the process died with its queues

	os::StateFile state(m.dir.file("state"));
	ServerNetworkSetup next({ m.system, m.forwarding, m.system }, state);
	ASSERT_EQ(Err::ok, next.recover(recovered, m.error));
	ASSERT_TRUE(recovered);
	m.expect_clean();
	ASSERT_EQ(Err::ok, next.recover(recovered, m.error));
	ASSERT_TRUE(!recovered);
}

TEST(a_failed_restore_stays_recorded_for_cleanup)
{
	Machine m;
	bool recovered = false;

	if (0 == ::geteuid())
	{
		SKIP("root ignores file permissions");
	}
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 1, server::Routing::on, m.error));
	ASSERT_EQ(0, ::chmod((m.proc + "/net/ipv4/ip_forward").c_str(), 0444));
	ASSERT_EQ(Err::io, m.setup.teardown(m.error));
	ASSERT_TRUE(!m.system.nat && !m.system.link_exists); // the rest was undone
	ASSERT_TRUE((std::vector<std::string>{ "ipv4_forward_old=0" } == m.recorded()));

	// `vpn-server --cleanup` finishes it.
	ASSERT_EQ(0, ::chmod((m.proc + "/net/ipv4/ip_forward").c_str(), 0644));
	os::StateFile state(m.dir.file("state"));
	ServerNetworkSetup cleanup({ m.system, m.forwarding, m.system }, state);
	ASSERT_EQ(Err::ok, cleanup.recover(recovered, m.error));
	ASSERT_TRUE(recovered);
	m.expect_clean();
}

TEST(a_left_over_record_keeps_the_original_value)
{
	Machine m;

	// An earlier run turned forwarding on and couldn't restore it.
	ASSERT_EQ(Err::ok, m.state.record("network", "ipv4_forward_old", "0"));
	test::write_text(m.proc + "/net/ipv4/ip_forward", "1\n");
	ASSERT_EQ(Err::ok, m.forwarding.enable(false, m.state, m.error));
	ASSERT_TRUE("0" == m.state.get("network", "ipv4_forward_old").value_or(""));
	ASSERT_EQ(Err::invalid, m.forwarding.restore("ipv4_forward_old", "2", m.error));
	ASSERT_EQ(Err::invalid, m.forwarding.restore("tun_created", "0", m.error));
}

TEST(a_value_that_is_already_right_is_not_written)
{
	if (0 == ::geteuid())
	{
		SKIP("root can write a read-only file");
	}
	Machine m;

	// As in a container: Docker turned forwarding on, and /proc/sys is read-only.
	test::write_text(m.proc + "/net/ipv4/ip_forward", "1\n");
	ASSERT_EQ(0, ::chmod((m.proc + "/net/ipv4/ip_forward").c_str(), 0444));
	ASSERT_EQ(Err::ok, m.forwarding.enable(false, m.state, m.error));
	ASSERT_TRUE("1" == m.state.get("network", "ipv4_forward_old").value_or(""));
	ASSERT_EQ(Err::ok, m.forwarding.restore("ipv4_forward_old", "1", m.error));
	ASSERT_EQ(Err::io, m.forwarding.restore("ipv4_forward_old", "0", m.error)); // a real change
}

TEST(other_forward_drops_are_reported)
{
	Machine m;

	m.system.drops = { "ip filter FORWARD" };
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 1, server::Routing::on, m.error));
	ASSERT_TRUE((std::vector<std::string>{ "ip filter FORWARD" } == m.setup.forward_drops()));
	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
}

TEST(nat_rules_match_the_doc)
{
	NatRules rules{ "vpns0", "eth0", { 10, 8, 0, 0 }, std::nullopt };
	std::string text = nat_table_commands(rules);

	ASSERT_TRUE(text.starts_with("add table inet useless_vpn_nat\ndelete table inet useless_vpn_nat\n"));
	ASSERT_TRUE(std::string::npos != text.find("type nat hook postrouting priority srcnat; policy accept;"));
	ASSERT_TRUE(std::string::npos != text.find("ip saddr 10.8.0.0/24 oifname \"eth0\" masquerade"));
	ASSERT_TRUE(std::string::npos == text.find("ip6 saddr"));
	ASSERT_TRUE(std::string::npos != text.find("iifname \"vpns0\" oifname \"eth0\" accept"));
	ASSERT_TRUE(std::string::npos !=
	            text.find("iifname \"eth0\" oifname \"vpns0\" ct state established,related accept"));
	ASSERT_TRUE(std::string::npos != text.find("iifname \"eth0\" oifname \"vpns0\" drop"));

	rules.subnet6 = std::array<std::uint8_t, 16>{ 0xFD, 0, 0, 8 };
	text = nat_table_commands(rules);
	ASSERT_TRUE(std::string::npos != text.find("ip6 saddr fd00:8::/64 oifname \"eth0\" masquerade"));
}

TEST(vpns0_gets_tcp_offloads_when_asked)
{
	Machine m;

	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 2, server::Routing::on, m.error));
	ASSERT_TRUE(m.system.vnet);
	ASSERT_TRUE(m.setup.tun_offload());
	ASSERT_TRUE(m.setup.offload_error().empty());
	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
	ASSERT_TRUE(!m.setup.tun_offload());

	m.settings.tun_offload = false;
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 2, server::Routing::on, m.error));
	ASSERT_TRUE(!m.system.vnet);
	ASSERT_TRUE(!m.setup.tun_offload());
	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
	m.expect_clean();
}

TEST(a_kernel_without_offloads_gets_plain_queues)
{
	Machine m;

	m.system.fail_on = "enable_offload";
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, 2, server::Routing::on, m.error));
	ASSERT_TRUE(!m.system.vnet);
	ASSERT_TRUE(!m.setup.tun_offload());
	ASSERT_TRUE("enable_offload failed" == m.setup.offload_error());
	ASSERT_EQ(2U, m.setup.queue_fds().size());
	ASSERT_TRUE(m.system.up);
	ASSERT_EQ(Err::ok, m.setup.teardown(m.error));
	m.expect_clean();
}
