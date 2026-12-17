#include "vpn/client/network_setup.hpp"

#include "vpn/os/netlink.hpp"
#include "vpn/os/privilege.hpp"
#include "vpn/os/tun.hpp"
#include "vpn/values.hpp"

#include <array>
#include <arpa/inet.h>
#include <unistd.h>
#include <utility>
#include <vector>

namespace vpn::client
{

namespace
{

using os::netlink::Route;

constexpr std::string_view NETWORK = "network";
constexpr std::string_view DNS = "dns";
constexpr std::string_view KILL_SWITCH = "killswitch";
constexpr std::array<std::string_view, 2> DEF1_ROUTES{ "0.0.0.0/1", "128.0.0.0/1" };
constexpr std::array<std::string_view, 2> IPV6_ROUTES{ "::/1", "8000::/1" };

std::string ip4_text(const TunConfig::Ip4& ip, unsigned prefix)
{
	return values::to_text(ip) + "/" + std::to_string(prefix);
}

std::string ip6_text(const TunIp6& ip)
{
	std::array<char, INET6_ADDRSTRLEN> text{};

	(void)::inet_ntop(AF_INET6, ip.ip.data(), text.data(), text.size());
	return std::string(text.data()) + "/" + std::to_string(ip.prefix_len);
}

/** @brief Keeps the first failure. */
void keep_first(Err& result, std::string& error, Err err, const std::string& message)
{
	if (Err::ok != err && Err::ok == result)
	{
		result = err;
		error = message;
	}
}

} // namespace

Err LinuxTun::open(const std::string& name, bool vnet_header, std::string& error)
{
	std::optional<os::Tun> tun = os::open_tun({ .name = name, .vnet_header = vnet_header }, error);

	if (!tun)
	{
		return Err::io;
	}
	fd_ = std::move(tun->fd);
	return Err::ok;
}

Err LinuxTun::enable_offload(std::string& error)
{
	return os::enable_tun_offload(fd_.get(), error);
}

int LinuxTun::fd() const noexcept
{
	return fd_.get();
}

Err LinuxTun::set_up(const std::string& name, std::uint32_t mtu, std::string& error)
{
	return os::netlink::set_link_up(name, mtu, error);
}

Err LinuxTun::add_address(const std::string& name, const std::string& address, std::string& error)
{
	return os::netlink::add_address(name, address, error);
}

Err LinuxTun::delete_address(const std::string& name, const std::string& address,
                             std::string& error)
{
	return os::netlink::delete_address(name, address, error);
}

Err LinuxTun::destroy(const std::string& name, std::string& error)
{
	// Only a device this run holds is ours. Otherwise it went with the run that made it, or it
	// belongs to another program: then it must stay.
	if (!fd_)
	{
		return Err::ok;
	}
	fd_.reset(); // the kernel deletes a TUN device with its last descriptor
	return os::netlink::delete_link(name, error);
}

Err check_privileges(const Settings& settings, const std::string& resolv_conf)
{
	if (0 == ::geteuid())
	{
		return Err::ok;
	}
	if (!os::has_net_admin())
	{
		return Err::invalid;
	}
	return (settings.dns_servers.empty() || 0 == ::access(resolv_conf.c_str(), W_OK)) ? Err::ok
	                                                                                  : Err::invalid;
}

NetworkSetup::NetworkSetup(NetworkOs os, os::StateFile& state) : os_(os), state_(state)
{
}

Err NetworkSetup::recover(bool& recovered, std::string& error)
{
	const Err loaded = state_.load();

	recovered = false;
	if (Err::io == loaded)
	{
		error = "can't read the state file";
		return Err::io;
	}
	// Err::protocol: the damaged lines are skipped, the rest is still undone.
	if (state_.entries().empty())
	{
		return Err::ok;
	}
	recovered = true;
	return teardown(false, error);
}

Err NetworkSetup::setup(const Settings& settings, const TunConfig& config, std::string& error)
{
	if (active_)
	{
		return update(settings, config, error);
	}
	const std::string tun(TUN_NAME);
	Route original;
	unsigned index = 0;

	// 1. The way to the server today.
	if (Err::ok != os_.routes.default_route(original, error) ||
	    Err::ok != os_.routes.index_of(original.interface, index, error))
	{
		error = "no IPv4 default route: " + error;
		return Err::io;
	}
	const auto record = [this, &error](std::string_view section, std::string_view key,
	                                   std::string_view value)
	{
		if (Err::ok != state_.record(section, key, value))
		{
			error = "can't record " + std::string(key) + " in the state file";
			return false;
		}
		return true;
	};
	if (!record(NETWORK, "orig_gateway", original.gateway) ||
	    !record(NETWORK, "orig_ifindex", std::to_string(index)))
	{
		return Err::io;
	}

	// 2. The server keeps that way when the default goes through the tunnel.
	const std::string server_route = ip4_text(settings.server_ip, 32);
	if (!record(NETWORK, "server_route", server_route))
	{
		return Err::io;
	}
	if (const Err err =
	        os_.routes.add_route({ server_route, original.gateway, original.interface }, error);
	    Err::ok != err)
	{
		return err;
	}

	// 3. tun0 with its addresses.
	if (!record(NETWORK, "tun_created", tun))
	{
		return Err::io;
	}
	if (const Err err = open_tun(tun, settings.tun_offload, error); Err::ok != err)
	{
		return err;
	}
	active_ = true;
	config_ = TunConfig{}; // no address yet
	if (const Err err = configure_tun(config, error); Err::ok != err)
	{
		return err;
	}

	// 4. The def1 routes. The original default route stays untouched.
	if (!record(NETWORK, "def1_routes", "true"))
	{
		return Err::io;
	}
	for (const std::string_view destination : DEF1_ROUTES)
	{
		if (const Err err = os_.routes.add_route({ std::string(destination), "", tun }, error);
		    Err::ok != err)
		{
			return err;
		}
	}

	// 5. DNS, 6. IPv6, 7. the kill switch.
	if (const Err err = apply_dns(settings, error); Err::ok != err)
	{
		return err;
	}
	if (const Err err = set_ipv6_mode(ipv6_mode(config), error); Err::ok != err)
	{
		return err;
	}
	return apply_kill_switch(settings, error);
}

/** @brief Makes the tunnel that is up follow a new TUN_CONFIG: addresses, MTU, DNS, IPv6. */
Err NetworkSetup::update(const Settings& settings, const TunConfig& config, std::string& error)
{
	if (const Err err = configure_tun(config, error); Err::ok != err)
	{
		return err;
	}
	if (const Err err = apply_dns(settings, error); Err::ok != err)
	{
		return err;
	}
	return set_ipv6_mode(ipv6_mode(config), error);
}

/** @brief Gives tun0 the config's addresses and MTU, replacing the old addresses. */
Err NetworkSetup::configure_tun(const TunConfig& config, std::string& error)
{
	const std::string tun(TUN_NAME);

	if (config.tun_ip != config_.tun_ip)
	{
		if (TunConfig::Ip4{} != config_.tun_ip)
		{
			if (const Err err =
			        os_.tun.delete_address(tun, ip4_text(config_.tun_ip, config_.prefix_len), error);
			    Err::ok != err)
			{
				return err;
			}
		}
		if (const Err err = os_.tun.add_address(tun, ip4_text(config.tun_ip, config.prefix_len), error);
		    Err::ok != err)
		{
			return err;
		}
	}
	if (config.tun_ip6 != config_.tun_ip6)
	{
		if (config_.tun_ip6)
		{
			if (const Err err = os_.tun.delete_address(tun, ip6_text(*config_.tun_ip6), error);
			    Err::ok != err)
			{
				return err;
			}
		}
		if (config.tun_ip6)
		{
			if (const Err err = os_.tun.add_address(tun, ip6_text(*config.tun_ip6), error);
			    Err::ok != err)
			{
				return err;
			}
		}
	}
	if (const Err err = os_.tun.set_up(tun, config.mtu, error); Err::ok != err)
	{
		return err;
	}
	const bool addresses_changed = config.tun_ip != config_.tun_ip || config.tun_ip6 != config_.tun_ip6;

	config_ = config;
	return addresses_changed ? restore_tun_routes(error) : Err::ok;
}

/**
 * @brief Adds the recorded routes through tun0 again. The kernel drops a device's IPv4 routes with
 *        its last IPv4 address, so a new address on a kept tunnel would lose the def1 routes.
 */
Err NetworkSetup::restore_tun_routes(std::string& error)
{
	const std::string tun(TUN_NAME);
	std::vector<std::string_view> destinations;

	if (state_.get(NETWORK, "def1_routes"))
	{
		destinations.insert(destinations.end(), DEF1_ROUTES.begin(), DEF1_ROUTES.end());
	}
	if ("routed" == state_.get(NETWORK, "ipv6_mode"))
	{
		destinations.insert(destinations.end(), IPV6_ROUTES.begin(), IPV6_ROUTES.end());
	}
	for (const std::string_view destination : destinations)
	{
		if (const Err err = os_.routes.add_route({ std::string(destination), "", tun }, error);
		    Err::ok != err)
		{
			return err;
		}
	}
	return Err::ok;
}

/** @brief The IPv6 mode a TUN_CONFIG needs. */
std::string NetworkSetup::ipv6_mode(const TunConfig& config)
{
	if (config.tun_ip6)
	{
		return "routed";
	}
	return os_.routes.host_has_ipv6() ? "blocked" : "skipped";
}

/**
 * @brief Routes IPv6 into the tunnel ("routed"), lets it fail at once instead of leaking
 *        ("blocked"), or leaves it alone on a host without IPv6 ("skipped").
 */
Err NetworkSetup::set_ipv6_mode(const std::string& mode, std::string& error)
{
	const std::optional<std::string> current = state_.get(NETWORK, "ipv6_mode");

	if (current == mode)
	{
		return Err::ok;
	}
	if (current)
	{
		if (const Err err = undo({ std::string(NETWORK), "ipv6_mode", *current }, error);
		    Err::ok != err)
		{
			return err;
		}
	}
	if (Err::ok != state_.record(NETWORK, "ipv6_mode", mode))
	{
		error = "can't record ipv6_mode in the state file";
		return Err::io;
	}
	if ("skipped" == mode)
	{
		return Err::ok;
	}
	for (const std::string_view destination : IPV6_ROUTES)
	{
		Route route{ std::string(destination) };

		route.interface = ("routed" == mode) ? std::string(TUN_NAME) : "";
		route.unreachable = "blocked" == mode;
		if (const Err err = os_.routes.add_route(route, error); Err::ok != err)
		{
			return err;
		}
	}
	return Err::ok;
}

Err NetworkSetup::teardown(bool keep_for_kill_switch, std::string& error)
{
	Err result = Err::ok;

	if (keep_for_kill_switch)
	{
		return Err::ok;
	}
	const Err err = state_.undo_all(
	    [this, &result, &error](const os::StateFile::Entry& entry)
	    {
		    std::string message;
		    const Err undone = undo(entry, message);

		    keep_first(result, error, undone, message);
		    return undone;
	    });
	keep_first(result, error, err, "can't update the state file");
	active_ = false;
	tun_offload_ = false;
	config_ = TunConfig{};
	return result;
}

Err NetworkSetup::apply_dns(const Settings& settings, std::string& error)
{
	if (!active_)
	{
		return Err::ok;
	}
	const std::vector<TunConfig::Ip4>& servers =
	    settings.dns_servers.empty() ? config_.dns : settings.dns_servers;

	if (!servers.empty())
	{
		return os_.dns.apply(servers, state_, error);
	}
	// No servers any more: the system's DNS comes back.
	if (!state_.get(DNS, "mode"))
	{
		return Err::ok;
	}
	if (const Err err = os_.dns.restore(state_, error); Err::ok != err)
	{
		return err;
	}
	for (const std::string_view key : { "mode", "backup", "symlink_target" })
	{
		if (Err::ok != state_.forget(DNS, key))
		{
			error = "can't update the state file";
			return Err::io;
		}
	}
	return Err::ok;
}

Err NetworkSetup::apply_kill_switch(const Settings& settings, std::string& error)
{
	const bool recorded = state_.get(KILL_SWITCH, "enabled").has_value();

	if (!active_)
	{
		return Err::ok;
	}
	if (settings.kill_switch)
	{
		if (!recorded && Err::ok != state_.record(KILL_SWITCH, "enabled", "true"))
		{
			error = "can't record the kill switch in the state file";
			return Err::io;
		}
		return os_.kill_switch.enable(
		    { std::string(TUN_NAME), settings.server_ip, settings.tcp_port, settings.udp_port },
		    error);
	}
	if (!recorded)
	{
		return Err::ok;
	}
	if (const Err err = os_.kill_switch.disable(error); Err::ok != err)
	{
		return err;
	}
	if (Err::ok != state_.forget(KILL_SWITCH, "enabled"))
	{
		error = "can't update the state file";
		return Err::io;
	}
	return Err::ok;
}

bool NetworkSetup::active() const noexcept
{
	return active_;
}

Err NetworkSetup::open_tun(const std::string& tun, bool offload, std::string& error)
{
	tun_offload_ = false;
	offload_error_.clear();
	if (offload)
	{
		std::string why;

		if (Err::ok == os_.tun.open(tun, true, why) && Err::ok == os_.tun.enable_offload(why))
		{
			tun_offload_ = true;
			offload_error_ = why; // what is missing, if anything
			return Err::ok;
		}
		// A plain tun0 works everywhere. Closing the descriptor deletes the device first.
		offload_error_ = why;
		std::string ignored;
		(void)os_.tun.destroy(tun, ignored);
	}
	return os_.tun.open(tun, false, error);
}

bool NetworkSetup::tun_offload() const noexcept
{
	return active_ && tun_offload_;
}

const std::string& NetworkSetup::offload_error() const noexcept
{
	return offload_error_;
}

int NetworkSetup::tun_fd() const noexcept
{
	return active_ ? os_.tun.fd() : -1;
}

/** @brief Undoes one recorded step. Entries that only hold facts for other steps undo nothing. */
Err NetworkSetup::undo(const os::StateFile::Entry& entry, std::string& error)
{
	if (KILL_SWITCH == entry.section && "enabled" == entry.key)
	{
		return os_.kill_switch.disable(error);
	}
	if (DNS == entry.section && "mode" == entry.key)
	{
		return os_.dns.restore(state_, error);
	}
	// Facts stay recorded while the step that needs them does, so a later try can still undo it.
	if (DNS == entry.section && state_.get(DNS, "mode"))
	{
		error = "kept for dns.mode";
		return Err::again;
	}
	if (NETWORK == entry.section && ("orig_gateway" == entry.key || "orig_ifindex" == entry.key) &&
	    state_.get(NETWORK, "server_route"))
	{
		error = "kept for network.server_route";
		return Err::again;
	}
	if (NETWORK != entry.section)
	{
		return Err::ok;
	}
	if ("ipv6_mode" == entry.key && "skipped" != entry.value)
	{
		return delete_tun_routes("blocked" == entry.value, IPV6_ROUTES[0], IPV6_ROUTES[1], error);
	}
	if ("def1_routes" == entry.key)
	{
		return delete_tun_routes(false, DEF1_ROUTES[0], DEF1_ROUTES[1], error);
	}
	if ("tun_created" == entry.key)
	{
		return os_.tun.destroy(entry.value, error);
	}
	if ("server_route" == entry.key)
	{
		const auto index =
		    values::parse_number(state_.get(NETWORK, "orig_ifindex").value_or(""), 1, UINT32_MAX);
		std::string interface;
		std::string ignored;

		// Without its interface the route is gone already.
		if (!index || Err::ok != os_.routes.name_of(*index, interface, ignored))
		{
			return Err::ok;
		}
		return os_.routes.delete_route(
		    { entry.value, state_.get(NETWORK, "orig_gateway").value_or(""), interface }, error);
	}
	return Err::ok;
}

/** @brief Deletes two routes. Routes through tun0 are gone already when tun0 is. */
Err NetworkSetup::delete_tun_routes(bool unreachable, std::string_view first,
                                    std::string_view second, std::string& error)
{
	const std::string tun(TUN_NAME);
	Err result = Err::ok;
	unsigned index = 0;
	std::string ignored;

	if (!unreachable && Err::ok != os_.routes.index_of(tun, index, ignored))
	{
		return Err::ok;
	}
	for (const std::string_view destination : { first, second })
	{
		Route route{ std::string(destination) };
		std::string message;

		route.interface = unreachable ? "" : tun;
		route.unreachable = unreachable;
		keep_first(result, error, os_.routes.delete_route(route, message), message);
	}
	return result;
}

} // namespace vpn::client
