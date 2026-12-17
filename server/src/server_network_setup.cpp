#include "vpn/server/server_network_setup.hpp"

#include "vpn/os/tun.hpp"
#include "vpn/values.hpp"

#include <array>
#include <arpa/inet.h>
#include <optional>

namespace vpn::server
{

namespace
{

constexpr std::string_view NETWORK = "network";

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

Err LinuxServerLinks::open_queues(const std::string& name, std::size_t count, bool vnet_header,
                                  std::vector<UniqueFd>& queues, std::string& error)
{
	queues.clear();
	for (std::size_t i = 0; count > i; ++i)
	{
		std::optional<os::Tun> queue = os::open_tun(
		    { .name = name, .multi_queue = true, .exclusive = 0 == i, .vnet_header = vnet_header },
		    error);

		if (!queue)
		{
			queues.clear();
			return Err::io;
		}
		queues.push_back(std::move(queue->fd));
	}
	return Err::ok;
}

Err LinuxServerLinks::enable_offload(int queue, std::string& error)
{
	return os::enable_tun_offload(queue, error);
}

Err LinuxServerLinks::set_up(const std::string& name, std::uint32_t mtu, std::string& error)
{
	return os::netlink::set_link_up(name, mtu, error);
}

Err LinuxServerLinks::add_address(const std::string& name, const std::string& address,
                                  std::string& error)
{
	return os::netlink::add_address(name, address, error);
}

Err LinuxServerLinks::delete_link(const std::string& name, std::string& error)
{
	return os::netlink::delete_link(name, error);
}

Err LinuxServerLinks::default_route(os::netlink::Route& route, std::string& error)
{
	return os::netlink::default_route(route, error);
}

ServerNetworkSetup::ServerNetworkSetup(ServerNetworkOs os, os::StateFile& state)
    : os_(os), state_(state)
{
}

Err ServerNetworkSetup::recover(bool& recovered, std::string& error)
{
	recovered = false;
	if (Err::io == state_.load())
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
	return teardown(error);
}

Err ServerNetworkSetup::setup(const ServerSettings& settings, std::size_t workers,
                              Routing routing, std::string& error)
{
	const std::string tun(SERVER_TUN_NAME);

	// 1. The egress interface.
	egress_ = settings.egress_interface;
	if (Routing::on == routing && egress_.empty())
	{
		os::netlink::Route route;

		if (Err::ok != os_.links.default_route(route, error))
		{
			error = "no egress_interface and no IPv4 default route: " + error;
			return Err::io;
		}
		egress_ = route.interface;
	}
	if (Routing::on == routing && !valid_interface_name(egress_))
	{
		error = "bad egress interface name: " + egress_;
		return Err::invalid;
	}

	// 2. vpns0 with one queue per worker.
	if (Err::ok != state_.record(NETWORK, "tun_created", tun))
	{
		error = "can't record tun_created in the state file";
		return Err::io;
	}
	if (const Err err = open_queues(tun, workers, settings.tun_offload, error); Err::ok != err)
	{
		return err;
	}
	TunConfig::Ip4 own = settings.subnet;
	own.back() = 1;
	if (const Err err = os_.links.add_address(tun, values::to_text(own) + "/24", error);
	    Err::ok != err)
	{
		return err;
	}
	if (settings.ipv6_enabled)
	{
		std::array<std::uint8_t, 16> own6 = settings.subnet6;
		std::array<char, INET6_ADDRSTRLEN> text{};

		own6.back() = 1;
		(void)::inet_ntop(AF_INET6, own6.data(), text.data(), text.size());
		if (const Err err = os_.links.add_address(tun, std::string(text.data()) + "/64", error);
		    Err::ok != err)
		{
			return err;
		}
	}
	if (const Err err = os_.links.set_up(tun, settings.mtu, error); Err::ok != err)
	{
		return err;
	}

	if (Routing::off == routing)
	{
		return Err::ok;
	}

	// 3. Forwarding.
	if (const Err err = os_.forwarding.enable(settings.ipv6_enabled, state_, error);
	    Err::ok != err)
	{
		return err;
	}

	// 4. The NAT and forward table.
	if (Err::ok != state_.record(NETWORK, "nat_table", NAT_TABLE))
	{
		error = "can't record nat_table in the state file";
		return Err::io;
	}
	NatRules rules{ tun, egress_, settings.subnet, std::nullopt };
	if (settings.ipv6_enabled)
	{
		rules.subnet6 = settings.subnet6;
	}
	if (const Err err = os_.nat.install(rules, error); Err::ok != err)
	{
		return err;
	}
	std::string ignored;
	forward_drops_.clear();
	(void)os_.nat.find_forward_drops(forward_drops_, ignored); // only for a warning
	return Err::ok;
}

Err ServerNetworkSetup::teardown(std::string& error)
{
	Err result = Err::ok;
	const Err err = state_.undo_all(
	    [this, &result, &error](const os::StateFile::Entry& entry)
	    {
		    std::string message;
		    const Err undone = undo(entry, message);

		    keep_first(result, error, undone, message);
		    return undone;
	    });

	keep_first(result, error, err, "can't update the state file");
	queues_.clear();
	tun_offload_ = false;
	return result;
}

Err ServerNetworkSetup::open_queues(const std::string& tun, std::size_t workers, bool offload,
                                       std::string& error)
{
	tun_offload_ = false;
	offload_error_.clear();
	if (offload)
	{
		std::string why;

		if (Err::ok == os_.links.open_queues(tun, workers, true, queues_, why) &&
		    Err::ok == os_.links.enable_offload(queues_.front().get(), why))
		{
			tun_offload_ = true;
			offload_error_ = why; // what is missing, if anything
			return Err::ok;
		}
		// Plain queues work everywhere. Closing the last queue deletes the device first.
		offload_error_ = why;
		queues_.clear();
	}
	return os_.links.open_queues(tun, workers, false, queues_, error);
}

bool ServerNetworkSetup::tun_offload() const noexcept
{
	return tun_offload_;
}

const std::string& ServerNetworkSetup::offload_error() const noexcept
{
	return offload_error_;
}

std::vector<int> ServerNetworkSetup::queue_fds() const
{
	std::vector<int> fds;

	fds.reserve(queues_.size());
	for (const UniqueFd& queue : queues_)
	{
		fds.push_back(queue.get());
	}
	return fds;
}

const std::string& ServerNetworkSetup::egress() const noexcept
{
	return egress_;
}

const std::vector<std::string>& ServerNetworkSetup::forward_drops() const noexcept
{
	return forward_drops_;
}

/** @brief Undoes one recorded step. */
Err ServerNetworkSetup::undo(const os::StateFile::Entry& entry, std::string& error)
{
	if (NETWORK != entry.section)
	{
		return Err::ok;
	}
	if ("nat_table" == entry.key)
	{
		return os_.nat.remove(error);
	}
	if ("ipv4_forward_old" == entry.key || "ipv6_forward_old" == entry.key)
	{
		return os_.forwarding.restore(entry.key, entry.value, error);
	}
	if ("tun_created" == entry.key)
	{
		// Only a device this run holds is ours. Otherwise it went with the run that made it, or it
		// belongs to another server that is running: then it must stay.
		if (queues_.empty())
		{
			return Err::ok;
		}
		queues_.clear(); // the kernel deletes a TUN device with its last queue
		return os_.links.delete_link(entry.value, error);
	}
	return Err::ok;
}

} // namespace vpn::server
