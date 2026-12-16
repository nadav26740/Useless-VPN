// NetworkSetup against a model of the system: tun0, routes and the kill switch are fakes, DNS is the
// real ResolvConfDns on temporary files. The kernel side is tested as root in
// test_network_setup_root.cpp.

#include "test_main.hpp"
#include "test_util.hpp"
#include "vpn/atomic_file.hpp"
#include "vpn/client/network_setup.hpp"
#include "vpn/os/privilege.hpp"

#include <algorithm>
#include <filesystem>
#include <map>
#include <set>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

using namespace vpn;
using namespace vpn::client;
using os::netlink::Route;

namespace
{

constexpr std::string_view ORIGINAL_DNS = "nameserver 192.168.1.1\n";

/** tun0, routes and the kill switch of a pretend machine. */
class FakeSystem final : public ITunDevice, public IRouteManager, public IKillSwitch
{
public:
	// The machine
	bool tun_exists = false;
	bool tun_up = false;
	bool vnet = false; // opened with IFF_VNET_HDR
	std::uint32_t mtu = 0;
	std::set<std::string> addresses;
	std::set<std::string> routes;
	std::optional<KillSwitchRules> kill_switch;
	bool has_default = true;
	bool has_ipv6 = true;
	std::string fail_on; // an operation that fails, e.g. "add_route 0.0.0.0/1"

	/** @brief The machine as it was before the client. */
	[[nodiscard]] bool pristine() const
	{
		return !tun_exists && addresses.empty() && routes.empty() && !kill_switch;
	}

	/** @brief What a crash leaves: the kernel deletes tun0 and its routes with the process. */
	void crash()
	{
		destroy_tun();
	}

	// ITunDevice
	Err open(const std::string& name, bool vnet_header, std::string& error) override
	{
		if (failing("open " + name, error))
		{
			return Err::io;
		}
		tun_exists = true;
		vnet = vnet_header;
		return Err::ok;
	}

	Err enable_offload(std::string& error) override
	{
		if (failing("enable_offload", error) || !tun_exists || !vnet)
		{
			return Err::io;
		}
		return Err::ok;
	}

	[[nodiscard]] int fd() const noexcept override
	{
		return tun_exists ? 42 : -1;
	}

	Err set_up(const std::string& name, std::uint32_t new_mtu, std::string& error) override
	{
		if (failing("set_up " + name, error) || !tun_exists)
		{
			return Err::io;
		}
		tun_up = true;
		mtu = new_mtu;
		return Err::ok;
	}

	Err add_address(const std::string& /*name*/, const std::string& address, std::string& error) override
	{
		if (failing("add_address " + address, error) || !tun_exists)
		{
			return Err::io;
		}
		addresses.insert(address);
		return Err::ok;
	}

	Err delete_address(const std::string& /*name*/, const std::string& address,
	                   std::string& error) override
	{
		if (failing("delete_address " + address, error))
		{
			return Err::io;
		}
		addresses.erase(address);
		if (std::ranges::none_of(addresses, [](const std::string& a) { return std::string::npos != a.find('.'); }))
		{
			// Linux drops a device's IPv4 routes with its last IPv4 address.
			std::erase_if(routes, [](const std::string& route)
			              { return std::string::npos != route.find('.') && route.ends_with(" dev tun0"); });
		}
		return Err::ok;
	}

	Err destroy(const std::string& name, std::string& error) override
	{
		if (failing("destroy " + name, error))
		{
			return Err::io;
		}
		destroy_tun();
		return Err::ok;
	}

	// IRouteManager
	Err default_route(Route& route, std::string& error) override
	{
		if (!has_default)
		{
			error = "no default route";
			return Err::io;
		}
		route = { "0.0.0.0/0", "192.168.1.1", "eth0" };
		return Err::ok;
	}

	Err add_route(const Route& route, std::string& error) override
	{
		if (failing("add_route " + route.destination, error) || !interface_exists(route))
		{
			return Err::io;
		}
		routes.insert(key(route));
		return Err::ok;
	}

	Err delete_route(const Route& route, std::string& error) override
	{
		if (failing("delete_route " + route.destination, error) || !interface_exists(route))
		{
			return Err::io;
		}
		routes.erase(key(route));
		return Err::ok;
	}

	Err index_of(const std::string& interface, unsigned& index, std::string& error) override
	{
		const std::map<std::string, unsigned> known = interfaces();
		const auto found = known.find(interface);

		if (known.end() == found)
		{
			error = "no " + interface;
			return Err::io;
		}
		index = found->second;
		return Err::ok;
	}

	Err name_of(unsigned index, std::string& interface, std::string& error) override
	{
		for (const auto& [name, number] : interfaces())
		{
			if (number == index)
			{
				interface = name;
				return Err::ok;
			}
		}
		error = "no interface";
		return Err::io;
	}

	[[nodiscard]] bool host_has_ipv6() override
	{
		return has_ipv6;
	}

	// IKillSwitch
	Err enable(const KillSwitchRules& rules, std::string& error) override
	{
		if (failing("enable", error))
		{
			return Err::io;
		}
		kill_switch = rules;
		return Err::ok;
	}

	Err disable(std::string& error) override
	{
		if (failing("disable", error))
		{
			return Err::io;
		}
		kill_switch.reset();
		return Err::ok;
	}

private:
	static std::string key(const Route& route)
	{
		return route.unreachable ? route.destination + " unreachable"
		                         : route.destination + " via " + route.gateway + " dev " + route.interface;
	}

	[[nodiscard]] std::map<std::string, unsigned> interfaces() const
	{
		std::map<std::string, unsigned> found{ { "lo", 1 }, { "eth0", 2 } };

		if (tun_exists)
		{
			found["tun0"] = 7;
		}
		return found;
	}

	[[nodiscard]] bool interface_exists(const Route& route) const
	{
		return route.interface.empty() || interfaces().contains(route.interface);
	}

	bool failing(const std::string& operation, std::string& error) const
	{
		if (operation == fail_on)
		{
			error = operation + " failed";
			return true;
		}
		return false;
	}

	void destroy_tun()
	{
		tun_exists = false;
		tun_up = false;
		vnet = false;
		addresses.clear();
		std::erase_if(routes, [](const std::string& route) { return route.ends_with(" dev tun0"); });
	}
};

/** A machine, its files and a NetworkSetup for it. */
struct Machine
{
	test::TempDir dir;
	std::string resolv = dir.file("resolv.conf");
	std::string state_path = dir.file("state");
	FakeSystem system;
	ResolvConfDns dns{ resolv, dir.file("resolv.conf.bak") };
	os::StateFile state{ state_path };
	NetworkSetup setup{ { system, system, dns, system }, state };
	Settings settings;
	TunConfig config;
	std::string error;

	Machine()
	{
		test::write_text(resolv, std::string(ORIGINAL_DNS));
		settings.server_ip = { 203, 0, 113, 10 };
		config.tun_ip = { 10, 8, 0, 5 };
		config.mtu = 1400;
		config.dns = { { 10, 8, 0, 1 } };
	}

	[[nodiscard]] std::string resolv_text() const
	{
		return test::read_text(resolv);
	}

	[[nodiscard]] bool state_file_exists() const
	{
		return 0 == ::access(state_path.c_str(), F_OK);
	}

	/** @brief The machine is as it was before the client. */
	void expect_clean() const
	{
		EXPECT_TRUE(system.pristine());
		EXPECT_EQ(std::string(ORIGINAL_DNS), resolv_text());
		EXPECT_TRUE(!state_file_exists());
	}
};

} // namespace

TEST(setup_builds_the_tunnel_and_teardown_removes_it)
{
	Machine m;

	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.setup.active());
	ASSERT_EQ(42, m.setup.tun_fd());
	ASSERT_TRUE(m.system.tun_up);
	ASSERT_EQ(1400U, m.system.mtu);
	ASSERT_TRUE((std::set<std::string>{ "10.8.0.5/24" } == m.system.addresses));
	ASSERT_TRUE((std::set<std::string>{ "203.0.113.10/32 via 192.168.1.1 dev eth0",
	                                    "0.0.0.0/1 via  dev tun0", "128.0.0.0/1 via  dev tun0",
	                                    "::/1 unreachable", "8000::/1 unreachable" } ==
	             m.system.routes));
	ASSERT_TRUE(resolv_conf_text(m.config.dns) == m.resolv_text());
	ASSERT_TRUE(!m.system.kill_switch);

	// The record, oldest first, as SRD/docs/05 §6 lists it.
	std::vector<std::string> keys;
	for (const os::StateFile::Entry& entry : m.state.entries())
	{
		keys.push_back(entry.section + "." + entry.key);
	}
	ASSERT_TRUE((std::vector<std::string>{ "network.orig_gateway", "network.orig_ifindex",
	                                       "network.server_route", "network.tun_created",
	                                       "network.def1_routes", "dns.backup", "dns.mode",
	                                       "network.ipv6_mode" } == keys));
	ASSERT_TRUE("2" == m.state.get("network", "orig_ifindex").value_or(""));
	ASSERT_TRUE("blocked" == m.state.get("network", "ipv6_mode").value_or(""));

	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	ASSERT_TRUE(!m.setup.active());
	ASSERT_EQ(-1, m.setup.tun_fd());
	m.expect_clean();
}

TEST(ipv6_is_routed_blocked_or_left_alone)
{
	Machine m;

	m.config.tun_ip6 = TunIp6{ { 0xFD, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5 }, 64 };
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.system.addresses.contains("fd00:8::5/64"));
	ASSERT_TRUE(m.system.routes.contains("::/1 via  dev tun0"));
	ASSERT_TRUE(m.system.routes.contains("8000::/1 via  dev tun0"));
	ASSERT_TRUE(!m.system.routes.contains("::/1 unreachable"));

	// The next session has no IPv6: the routes switch to blocked.
	m.config.tun_ip6.reset();
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(!m.system.addresses.contains("fd00:8::5/64"));
	ASSERT_TRUE(!m.system.routes.contains("::/1 via  dev tun0"));
	ASSERT_TRUE(m.system.routes.contains("::/1 unreachable"));
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();

	// A host without IPv6 gets nothing, and the record says so.
	m.system.has_ipv6 = false;
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE("skipped" == m.state.get("network", "ipv6_mode").value_or(""));
	ASSERT_EQ(3U, m.system.routes.size());
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(a_crash_is_undone_at_the_next_start)
{
	Machine m;
	bool recovered = false;

	m.settings.kill_switch = true;
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.system.kill_switch);
	m.system.crash();

	// The next run, with its own objects.
	os::StateFile state(m.state_path);
	NetworkSetup next({ m.system, m.system, m.dns, m.system }, state);
	ASSERT_EQ(Err::ok, next.recover(recovered, m.error));
	ASSERT_TRUE(recovered);
	m.expect_clean();

	ASSERT_EQ(Err::ok, next.recover(recovered, m.error));
	ASSERT_TRUE(!recovered);
}

TEST(a_failed_setup_is_undone)
{
	for (const std::string step :
	     { "open tun0", "add_address 10.8.0.5/24", "set_up tun0", "add_route 203.0.113.10/32",
	       "add_route 128.0.0.0/1", "add_route 8000::/1", "enable" })
	{
		Machine m;

		m.settings.kill_switch = true;
		m.system.fail_on = step;
		ASSERT_EQ(Err::io, m.setup.setup(m.settings, m.config, m.error));
		ASSERT_TRUE(m.error == step + " failed");
		ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
		m.expect_clean();
	}
}

TEST(no_default_route_means_no_setup)
{
	Machine m;

	m.system.has_default = false;
	ASSERT_EQ(Err::io, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.error.starts_with("no IPv4 default route"));
	ASSERT_TRUE(m.state.entries().empty());
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(a_failed_undo_stays_recorded_for_later)
{
	Machine m;

	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	m.system.fail_on = "delete_route 203.0.113.10/32";
	ASSERT_EQ(Err::io, m.setup.teardown(false, m.error));
	ASSERT_TRUE("delete_route 203.0.113.10/32 failed" == m.error);
	ASSERT_EQ(std::string(ORIGINAL_DNS), m.resolv_text()); // the rest was still undone
	ASSERT_TRUE(!m.system.tun_exists);
	ASSERT_TRUE(m.state.get("network", "server_route"));
	ASSERT_TRUE(m.state.get("network", "orig_ifindex")); // still needed to undo it
	ASSERT_TRUE(m.state.get("network", "orig_gateway"));

	m.system.fail_on.clear();
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(tun0_gets_tcp_offloads_unless_the_setting_or_the_kernel_says_no)
{
	{
		Machine m;

		ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
		ASSERT_TRUE(m.system.vnet);
		ASSERT_TRUE(m.setup.tun_offload());
		ASSERT_TRUE(m.setup.offload_error().empty());
		ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
		ASSERT_TRUE(!m.setup.tun_offload());
		m.expect_clean();
	}
	{
		Machine m;

		m.settings.tun_offload = false;
		ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
		ASSERT_TRUE(!m.system.vnet);
		ASSERT_TRUE(!m.setup.tun_offload());
		ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
		m.expect_clean();
	}
	{
		Machine m;

		m.system.fail_on = "enable_offload";
		ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
		ASSERT_TRUE(!m.system.vnet); // opened again, plain
		ASSERT_TRUE(m.system.tun_up);
		ASSERT_TRUE(!m.setup.tun_offload());
		ASSERT_TRUE("enable_offload failed" == m.setup.offload_error());
		ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
		m.expect_clean();
	}
}

TEST(a_kept_tunnel_keeps_its_offloads)
{
	Machine m;

	m.settings.kill_switch = true;
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_EQ(Err::ok, m.setup.teardown(true, m.error));
	ASSERT_TRUE(m.setup.tun_offload());
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.setup.tun_offload() && m.system.vnet);
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(the_kill_switch_keeps_the_tunnel_across_a_reconnect)
{
	Machine m;

	m.settings.kill_switch = true;
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(m.system.kill_switch);
	ASSERT_TRUE("tun0" == m.system.kill_switch->tun_name);
	ASSERT_EQ(443, m.system.kill_switch->tcp_port);

	ASSERT_EQ(Err::ok, m.setup.teardown(true, m.error));
	ASSERT_TRUE(m.setup.active() && m.system.tun_exists && m.system.kill_switch);

	// The new session got another address, MTU and DNS server.
	m.config.tun_ip = { 10, 8, 0, 9 };
	m.config.mtu = 1300;
	m.config.dns = { { 9, 9, 9, 9 } };
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE((std::set<std::string>{ "10.8.0.9/24" } == m.system.addresses));
	ASSERT_TRUE(m.system.routes.contains("0.0.0.0/1 via  dev tun0")); // added again
	ASSERT_TRUE(m.system.routes.contains("128.0.0.0/1 via  dev tun0"));
	ASSERT_EQ(1300U, m.system.mtu);
	ASSERT_TRUE(resolv_conf_text(m.config.dns) == m.resolv_text());
	ASSERT_EQ(1, std::ranges::count_if(m.state.entries(), [](const os::StateFile::Entry& e)
	                                   { return "tun_created" == e.key; }));

	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(dns_follows_the_settings_and_the_server)
{
	Machine m;

	// Nothing pushed and nothing set: DNS is left alone.
	m.config.dns.clear();
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_EQ(std::string(ORIGINAL_DNS), m.resolv_text());
	ASSERT_TRUE(!m.state.get("dns", "mode"));

	// Set at runtime, changed, then cleared again.
	m.settings.dns_servers = { { 1, 1, 1, 1 } };
	ASSERT_EQ(Err::ok, m.setup.apply_dns(m.settings, m.error));
	ASSERT_TRUE(resolv_conf_text(m.settings.dns_servers) == m.resolv_text());
	m.settings.dns_servers = { { 8, 8, 8, 8 }, { 8, 8, 4, 4 } };
	ASSERT_EQ(Err::ok, m.setup.apply_dns(m.settings, m.error));
	ASSERT_TRUE(resolv_conf_text(m.settings.dns_servers) == m.resolv_text());
	m.settings.dns_servers.clear();
	ASSERT_EQ(Err::ok, m.setup.apply_dns(m.settings, m.error));
	ASSERT_EQ(std::string(ORIGINAL_DNS), m.resolv_text());
	ASSERT_TRUE(!m.state.get("dns", "mode") && !m.state.get("dns", "backup"));

	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();

	// The settings win over what the server pushes.
	m.config.dns = { { 10, 8, 0, 1 } };
	m.settings.dns_servers = { { 1, 0, 0, 1 } };
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	ASSERT_TRUE(resolv_conf_text(m.settings.dns_servers) == m.resolv_text());
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(the_kill_switch_follows_the_setting)
{
	Machine m;

	ASSERT_EQ(Err::ok, m.setup.apply_kill_switch(m.settings, m.error)); // down: nothing to do
	ASSERT_EQ(Err::ok, m.setup.setup(m.settings, m.config, m.error));
	m.settings.kill_switch = true;
	ASSERT_EQ(Err::ok, m.setup.apply_kill_switch(m.settings, m.error));
	ASSERT_TRUE(m.system.kill_switch);
	ASSERT_EQ(Err::ok, m.setup.apply_kill_switch(m.settings, m.error)); // twice is fine
	m.settings.kill_switch = false;
	ASSERT_EQ(Err::ok, m.setup.apply_kill_switch(m.settings, m.error));
	ASSERT_TRUE(!m.system.kill_switch);
	ASSERT_TRUE(!m.state.get("killswitch", "enabled"));
	ASSERT_EQ(Err::ok, m.setup.teardown(false, m.error));
	m.expect_clean();
}

TEST(kill_switch_rules_match_the_doc)
{
	const std::string text = kill_switch_commands({ "tun0", { 203, 0, 113, 10 }, 443, 52550 });

	ASSERT_TRUE(text.starts_with("add table inet vpnclient_killswitch\n"
	                             "delete table inet vpnclient_killswitch\n"));
	ASSERT_TRUE(std::string::npos != text.find("policy drop;"));
	ASSERT_TRUE(std::string::npos != text.find("oifname \"lo\" accept"));
	ASSERT_TRUE(std::string::npos != text.find("oifname \"tun0\" accept"));
	ASSERT_TRUE(std::string::npos != text.find("ip daddr 203.0.113.10 tcp dport 443 accept"));
	ASSERT_TRUE(std::string::npos != text.find("ip daddr 203.0.113.10 udp dport 52550 accept"));
}

TEST(dns_replaces_a_symlink_without_touching_its_target)
{
	const test::TempDir dir;
	const std::string stub = dir.file("stub-resolv.conf");
	const std::string resolv = dir.file("resolv.conf");
	ResolvConfDns dns(resolv, dir.file("backup"));
	os::StateFile state(dir.file("state"));
	std::string error;
	const std::vector<TunConfig::Ip4> servers{ { 10, 8, 0, 1 } };

	test::write_text(stub, "nameserver 127.0.0.53\n");
	ASSERT_EQ(0, ::symlink("stub-resolv.conf", resolv.c_str()));
	ASSERT_EQ(Err::ok, dns.apply(servers, state, error));
	ASSERT_TRUE("symlink" == state.get("dns", "mode").value_or(""));
	ASSERT_TRUE("stub-resolv.conf" == state.get("dns", "symlink_target").value_or(""));
	ASSERT_TRUE(resolv_conf_text(servers) == test::read_text(resolv));
	ASSERT_TRUE("nameserver 127.0.0.53\n" == test::read_text(stub));

	struct stat info = {};
	ASSERT_EQ(0, ::lstat(resolv.c_str(), &info));
	ASSERT_TRUE(S_ISREG(info.st_mode));

	ASSERT_EQ(Err::ok, dns.restore(state, error));
	ASSERT_EQ(Err::ok, dns.restore(state, error)); // twice is fine
	ASSERT_EQ(0, ::lstat(resolv.c_str(), &info));
	ASSERT_TRUE(S_ISLNK(info.st_mode));
	ASSERT_TRUE("nameserver 127.0.0.53\n" == test::read_text(resolv));
}

TEST(dns_never_restores_an_old_backup)
{
	const test::TempDir dir;
	const std::string resolv = dir.file("resolv.conf");
	const std::string backup = dir.file("backup");
	ResolvConfDns dns(resolv, backup);
	os::StateFile state(dir.file("state"));
	std::string error;

	test::write_text(resolv, "nameserver 192.168.1.1\n");
	test::write_text(backup, "nameserver 6.6.6.6\n"); // left by some old run
	ASSERT_EQ(Err::ok, dns.apply(std::vector<TunConfig::Ip4>{ { 10, 8, 0, 1 } }, state, error));
	ASSERT_EQ(Err::ok, dns.restore(state, error));
	ASSERT_TRUE("nameserver 192.168.1.1\n" == test::read_text(resolv));
	ASSERT_EQ(Err::ok, dns.restore(state, error)); // the backup is used up: nothing happens
	ASSERT_TRUE("nameserver 192.168.1.1\n" == test::read_text(resolv));

	ASSERT_EQ(Err::invalid, dns.apply({}, state, error));
	ASSERT_EQ(0, ::unlink(resolv.c_str()));
	os::StateFile fresh(dir.file("fresh"));
	ASSERT_EQ(Err::io, dns.apply(std::vector<TunConfig::Ip4>{ { 1, 1, 1, 1 } }, fresh, error));
	ASSERT_TRUE(fresh.entries().empty()); // nothing recorded for a missing resolv.conf
}

TEST(dns_is_restored_from_another_filesystem)
{
	const std::filesystem::path other = "/dev/shm";
	struct stat here = {};
	struct stat there = {};
	const test::TempDir etc;

	if (0 != ::stat(etc.file("").c_str(), &here) || 0 != ::stat(other.c_str(), &there) ||
	    here.st_dev == there.st_dev || 0 != ::access(other.c_str(), W_OK))
	{
		SKIP("needs a writable /dev/shm on another filesystem than the temporary folder");
	}
	const test::TempDir var(other);
	const std::string resolv = etc.file("resolv.conf");
	const std::string backup = var.file("resolv.conf.bak");
	ResolvConfDns dns(resolv, backup);
	os::StateFile state(var.file("state"));
	std::string error;
	const std::vector<TunConfig::Ip4> servers{ { 10, 8, 0, 1 } };

	test::write_text(resolv, ORIGINAL_DNS, 0640);
	ASSERT_EQ(Err::ok, dns.apply(servers, state, error));
	ASSERT_TRUE(resolv_conf_text(servers) == test::read_text(resolv));
	ASSERT_EQ(Err::ok, dns.restore(state, error));
	ASSERT_EQ(std::string(ORIGINAL_DNS), test::read_text(resolv));
	ASSERT_EQ(0, ::stat(resolv.c_str(), &here));
	ASSERT_EQ(0640U, here.st_mode & 0777U);
	ASSERT_TRUE(!std::filesystem::exists(backup));
	ASSERT_TRUE(!std::filesystem::exists(resolv + ".vpn-new"));

	// Twice is fine, and it doesn't undo a change made since.
	test::write_text(resolv, "nameserver 192.168.1.2\n");
	ASSERT_EQ(Err::ok, dns.restore(state, error));
	ASSERT_TRUE("nameserver 192.168.1.2\n" == test::read_text(resolv));
}

TEST(privileges_are_checked_at_startup)
{
	Settings settings;
	const test::TempDir dir;
	const std::string resolv = dir.file("resolv.conf");

	test::write_text(resolv, "nameserver 1.1.1.1\n");
	if (0 == ::geteuid())
	{
		ASSERT_EQ(Err::ok, check_privileges(settings, resolv));
		return;
	}
	if (!os::has_net_admin())
	{
		ASSERT_EQ(Err::invalid, check_privileges(settings, resolv));
		return;
	}
	// CAP_NET_ADMIN without root: resolv.conf must be writable when DNS servers are set.
	ASSERT_EQ(Err::ok, check_privileges(settings, resolv));
	settings.dns_servers = { { 1, 1, 1, 1 } };
	ASSERT_EQ(0, ::chmod(resolv.c_str(), 0444));
	ASSERT_EQ(Err::invalid, check_privileges(settings, resolv));
}
