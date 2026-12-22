#include "vpn/client/control_server.hpp"

#include "vpn/values.hpp"

#include <arpa/inet.h>
#include <array>
#include <chrono>
#include <exception>
#include <format>
#include <grp.h>
#include <netinet/in.h>
#include <new>
#include <unistd.h>
#include <utility>
#include <vector>

namespace vpn::client
{

namespace
{

using loop::LineServer;

std::string ip4_text(const std::optional<TunConfig>& tun)
{
	return tun ? std::format("{}/{}", values::to_text(tun->tun_ip), tun->prefix_len) : "none";
}

std::string ip6_text(const std::optional<TunConfig>& tun)
{
	std::array<char, INET6_ADDRSTRLEN> text{};

	if (!tun || !tun->tun_ip6 ||
	    nullptr == ::inet_ntop(AF_INET6, tun->tun_ip6->ip.data(), text.data(), text.size()))
	{
		return "none";
	}
	return std::format("{}/{}", text.data(), tun->tun_ip6->prefix_len);
}

/** @return ISO 8601 UTC to the second, e.g. "2026-12-18T09:30:00Z", or "none". */
std::string time_text(const std::optional<std::chrono::system_clock::time_point>& time)
{
	return time ? std::format("{:%FT%TZ}", std::chrono::floor<std::chrono::seconds>(*time)) : "none";
}

/** chown's "leave the owner as it is". */
constexpr uid_t KEEP_OWNER = static_cast<uid_t>(-1);
/** Room for one group entry with its member list; getgrnam_r answers ERANGE beyond it. */
constexpr std::size_t GROUP_ENTRY_BYTES = 16384;

/**
 * @brief Looks up a group by name.
 * @param name The group name.
 * @param gid Receives its ID.
 * @return Err::ok, or Err::invalid when there is no such group or it can't be read.
 */
Err group_id(const std::string& name, gid_t& gid)
{
	std::vector<char> buffer(GROUP_ENTRY_BYTES);
	group entry{};
	group* found = nullptr;

	if (0 != ::getgrnam_r(name.c_str(), &entry, buffer.data(), buffer.size(), &found) ||
	    nullptr == found)
	{
		return Err::invalid;
	}
	gid = found->gr_gid;
	return Err::ok;
}

} // namespace

const char* to_string(ClientState state) noexcept
{
	switch (state)
	{
	case ClientState::startup:
		return "STARTUP";
	case ClientState::connecting:
		return "CONNECTING";
	case ClientState::network_setup:
		return "NETWORK_SETUP";
	case ClientState::running:
		return "RUNNING";
	case ClientState::reconnecting:
		return "RECONNECTING";
	case ClientState::terminating:
		return "TERMINATING";
	}
	return "UNKNOWN";
}

ControlServer::ControlServer(loop::EventLoop& loop, ControlActions& actions, Logger& logger)
    : actions_(actions), logger_(logger), alive_(std::make_shared<bool>(true))
{
	LineServer::Commands commands{
		{ "status", command(1, &ControlServer::status) },
		{ "get", command(2, &ControlServer::get) },
		{ "set", command(3, &ControlServer::set) },
		{ "fingerprint", command(2, &ControlServer::fingerprint) },
		{ "subscribe", command(1, &ControlServer::subscribe) },
		{ "disconnect", command(1, &ControlServer::disconnect) },
		{ "quit", command(1, &ControlServer::quit) },
	};

	server_ = std::make_unique<LineServer>(loop, std::move(commands));
}

ControlServer::~ControlServer()
{
	*alive_ = false;
}

Err ControlServer::open(const std::string& path, const std::string& group, std::string& error)
{
	gid_t gid = 0;

	if (!group.empty() && Err::ok != group_id(group, gid))
	{
		error = "control socket group " + group + " doesn't exist";
		return Err::invalid;
	}
	Err err = server_->bind(path, group.empty() ? SOCKET_MODE : GROUP_SOCKET_MODE);

	if (Err::ok == err && !group.empty() && 0 != ::lchown(path.c_str(), KEEP_OWNER, gid))
	{
		error = "can't give the control socket " + path + " to group " + group;
		return Err::io;
	}

	switch (err)
	{
	case Err::ok:
		err = server_->listen();
		if (Err::ok != err)
		{
			error = "can't listen on the control socket " + path;
		}
		break;
	case Err::busy:
		error = "control socket " + path + " is in use, or isn't a socket";
		break;
	case Err::invalid:
		error = "control socket path is too long: " + path;
		break;
	default:
		error = "can't create the control socket " + path;
		break;
	}
	return err;
}

void ControlServer::broadcast(std::string_view text)
{
	server_->broadcast(text);
}

std::string ControlServer::status_text(const ClientStatus& status)
{
	const bool has_version = status.peer && !status.peer->software_version.empty();

	return std::format("state={} transport={} tun_ip={} tun_ip6={} server={} rx_packets={} "
	                   "tx_packets={} dropped={} reconnects={} rx_bytes={} tx_bytes={} since={} "
	                   "protocol={} server_version={} key_exchange={}",
	                   to_string(status.state),
	                   status.transport ? to_string(*status.transport) : "none",
	                   ip4_text(status.tun), ip6_text(status.tun), values::to_text(status.server),
	                   status.counters.rx_packets, status.counters.tx_packets,
	                   status.counters.dropped, status.reconnects, status.counters.rx_bytes,
	                   status.counters.tx_bytes, time_text(status.since),
	                   status.peer ? std::to_string(static_cast<unsigned>(status.peer->protocol))
	                               : "none",
	                   has_version ? status.peer->software_version : "none",
	                   status.peer ? to_string(status.peer->key_exchange) : "none");
}

LineServer::Handler ControlServer::command(std::size_t fields, Run run)
{
	return [this, fields, run](LineServer::ClientId client, LineServer::Args args)
	{
		if (fields != args.size())
		{
			(void)server_->reply(client, line::Kind::err, "bad_command");
			return;
		}
		try
		{
			(this->*run)(client, args);
		}
		catch (const std::bad_alloc&)
		{
			throw; // LineServer disconnects the client
		}
		catch (const std::exception& error)
		{
			logger_.error("control: {} failed: {}", args[0], error.what());
			(void)server_->reply(client, line::Kind::err, "internal");
		}
	};
}

void ControlServer::status(LineServer::ClientId client, LineServer::Args /*args*/)
{
	actions_.query_status(
	    [this, alive = std::weak_ptr<bool>(alive_), client](const ClientStatus& status)
	    {
		    if (!alive.expired())
		    {
			    (void)server_->reply(client, line::Kind::ok, status_text(status));
		    }
	    });
}

void ControlServer::get(LineServer::ClientId client, LineServer::Args args)
{
	std::string value;

	if (Err::ok != actions_.get(args[1], value))
	{
		(void)server_->reply(client, line::Kind::err, "unknown_key");
		return;
	}
	(void)server_->reply(client, line::Kind::ok, std::format("{}={}", args[1], value));
}

void ControlServer::set(LineServer::ClientId client, LineServer::Args args)
{
	actions_.set(
	    args[1], args[2],
	    [this, alive = std::weak_ptr<bool>(alive_), client](const SetReply& reply)
	    {
		    if (alive.expired())
		    {
			    return;
		    }
		    switch (reply.kind)
		    {
		    case SetReply::Kind::ok:
			    (void)server_->reply(client, line::Kind::ok);
			    return;
		    case SetReply::Kind::rejected:
			    (void)server_->reply(client, line::Kind::err, "rejected " + reply.reason);
			    return;
		    case SetReply::Kind::busy:
			    (void)server_->reply(client, line::Kind::err, "busy");
			    return;
		    case SetReply::Kind::not_connected:
			    (void)server_->reply(client, line::Kind::err, "not_connected");
			    return;
		    case SetReply::Kind::invalid:
			    (void)server_->reply(client, line::Kind::err, "invalid " + reply.reason);
			    return;
		    }
	    });
}

void ControlServer::fingerprint(LineServer::ClientId client, LineServer::Args args)
{
	if ("accept" != args[1] && "reject" != args[1])
	{
		(void)server_->reply(client, line::Kind::err, "bad_command");
		return;
	}
	if (Err::ok != actions_.fingerprint("accept" == args[1]))
	{
		(void)server_->reply(client, line::Kind::err, "no_pending_fingerprint");
		return;
	}
	logger_.info("control: fingerprint {}ed", args[1]);
	(void)server_->reply(client, line::Kind::ok);
}

void ControlServer::subscribe(LineServer::ClientId client, LineServer::Args /*args*/)
{
	server_->subscribe(client);
	(void)server_->reply(client, line::Kind::ok);
	// A question asked before this client came: the others see it again, which is harmless.
	if (const std::optional<std::string> pending = actions_.pending_event())
	{
		server_->broadcast(*pending);
	}
}

void ControlServer::disconnect(LineServer::ClientId client, LineServer::Args /*args*/)
{
	logger_.info("control: disconnect");
	(void)server_->reply(client, line::Kind::ok);
	actions_.disconnect();
}

void ControlServer::quit(LineServer::ClientId client, LineServer::Args /*args*/)
{
	server_->disconnect(client);
}

} // namespace vpn::client
