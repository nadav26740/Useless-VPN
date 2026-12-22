#include "vpn/server/admin_server.hpp"

#include "vpn/bundle.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/values.hpp"

#include <arpa/inet.h>
#include <array>
#include <exception>
#include <format>
#include <new>
#include <netinet/in.h>
#include <utility>

namespace vpn::server
{

namespace
{

using loop::LineServer;

std::string ip6_text(const std::optional<TunIp6>& ip6)
{
	std::array<char, INET6_ADDRSTRLEN> text{};

	if (!ip6 || nullptr == ::inet_ntop(AF_INET6, ip6->ip.data(), text.data(), text.size()))
	{
		return "none";
	}
	return text.data();
}

} // namespace

AdminServer::AdminServer(loop::EventLoop& loop, AdminActions& actions, Logger& logger)
    : actions_(actions), logger_(logger), alive_(std::make_shared<bool>(true))
{
	LineServer::Commands commands{
		{ "status", command(1, &AdminServer::status) },
		{ "sessions", command(1, &AdminServer::sessions) },
		{ "kick", command(2, &AdminServer::kick) },
		{ "reload", command(1, &AdminServer::reload) },
		{ "create_user", command(2, &AdminServer::create_user) },
		{ "delete_user", command(2, &AdminServer::delete_user) },
		{ "list_users", command(1, &AdminServer::list_users) },
		{ "shutdown", command(1, &AdminServer::shutdown) },
		{ "quit", command(1, &AdminServer::quit) },
	};

	server_ = std::make_unique<LineServer>(loop, std::move(commands));
}

AdminServer::~AdminServer()
{
	*alive_ = false;
}

LineServer::Handler AdminServer::command(std::size_t fields, Run run)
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
			logger_.error("admin: {} failed: {}", args[0], error.what());
			(void)server_->reply(client, line::Kind::err, "internal");
		}
	};
}

Err AdminServer::bind(const std::string& path, std::string& error)
{
	const Err err = server_->bind(path, SOCKET_MODE);

	switch (err)
	{
	case Err::ok:
		break;
	case Err::busy:
		error = "admin socket " + path + " is in use, or isn't a socket";
		break;
	case Err::invalid:
		error = "admin socket path is too long: " + path;
		break;
	default:
		error = "can't create the admin socket " + path;
		break;
	}
	return err;
}

Err AdminServer::listen()
{
	return server_->listen();
}

std::string AdminServer::status_text(const AdminStatus& status)
{
	return std::format("state={} sessions={} max={} pending={} uptime_s={} rx_packets={} "
	                   "tx_packets={} dropped={}",
	                   status.state, status.sessions, status.max, status.pending, status.uptime_s,
	                   status.rx_packets, status.tx_packets, status.dropped);
}

std::string AdminServer::session_text(const worker::SessionRow& row)
{
	return std::format("name={} fp={} tun_ip={} tun_ip6={} peer={} transport={} since={} rx={} "
	                   "tx={} protocol={} version={} key_exchange={}",
	                   row.name, keyfile::fingerprint(row.key), values::to_text(row.tun_ip),
	                   ip6_text(row.tun_ip6), row.peer,
	                   (Transport::udp == row.transport) ? "udp" : "tcp",
	                   bundle::format_time(row.since), row.rx_packets, row.tx_packets,
	                   static_cast<unsigned>(row.client.protocol),
	                   row.client.software_version.empty() ? "none" : row.client.software_version,
	                   to_string(row.client.key_exchange));
}

void AdminServer::status(LineServer::ClientId client, LineServer::Args /*args*/)
{
	actions_.query_status(
	    [this, alive = std::weak_ptr<bool>(alive_), client](const AdminStatus& status)
	    {
		    if (!alive.expired())
		    {
			    (void)server_->reply(client, line::Kind::ok, status_text(status));
		    }
	    });
}

void AdminServer::sessions(LineServer::ClientId client, LineServer::Args /*args*/)
{
	actions_.query_sessions(
	    [this, alive = std::weak_ptr<bool>(alive_), client](const std::vector<worker::SessionRow>& rows)
	    {
		    if (alive.expired())
		    {
			    return;
		    }
		    std::vector<std::string> lines;

		    lines.reserve(rows.size());
		    for (const worker::SessionRow& row : rows)
		    {
			    lines.push_back(session_text(row));
		    }
		    (void)server_->reply_rows(client, lines);
	    });
}

void AdminServer::kick(LineServer::ClientId client, LineServer::Args args)
{
	crypto::PublicKey key{};

	if (keyfile::KEY_TEXT_SIZE != args[1].size() ||
	    Err::ok != keyfile::decode_key(args[1], key))
	{
		(void)server_->reply(client, line::Kind::err, "bad_command");
		return;
	}
	if (!actions_.kick(key))
	{
		(void)server_->reply(client, line::Kind::err, "not_found");
		return;
	}
	logger_.info("admin: kicked {}", keyfile::fingerprint(key));
	(void)server_->reply(client, line::Kind::ok);
}

void AdminServer::reload(LineServer::ClientId client, LineServer::Args /*args*/)
{
	std::size_t users = 0;
	FileError error;

	if (Err::ok != actions_.reload(users, error))
	{
		logger_.error("admin: reload failed, the old list stays: line {}: {}", error.line,
		              error.reason);
		(void)server_->reply(client, line::Kind::err,
		                     std::format("invalid {} {}", error.line, error.reason));
		return;
	}
	logger_.info("admin: reloaded {} users", users);
	(void)server_->reply(client, line::Kind::ok, std::format("users={}", users));
}

void AdminServer::create_user(LineServer::ClientId client, LineServer::Args args)
{
	CreatedUser created;
	std::string reason;

	switch (actions_.create_user(args[1], created, reason))
	{
	case Err::ok:
		logger_.warn("admin: created user {}: copy the bundle to the client securely, then "
		             "delete it",
		             args[1]);
		(void)server_->reply(client, line::Kind::ok,
		                     std::format("bundle={} fingerprint={}", created.bundle_path,
		                                 created.fingerprint));
		return;
	case Err::invalid:
		(void)server_->reply(client, line::Kind::err, "invalid_name");
		return;
	case Err::busy:
		(void)server_->reply(client, line::Kind::err, "exists");
		return;
	case Err::crypto:
		reason = "can't make a key";
		break;
	default:
		break;
	}
	logger_.error("admin: create_user {} failed: {}", args[1], reason);
	(void)server_->reply(client, line::Kind::err, "io " + reason);
}

void AdminServer::delete_user(LineServer::ClientId client, LineServer::Args args)
{
	std::string reason;

	switch (actions_.delete_user(args[1], reason))
	{
	case Err::ok:
		if (!reason.empty())
		{
			logger_.warn("admin: deleted user {}, but {}", args[1], reason);
		}
		else
		{
			logger_.info("admin: deleted user {}", args[1]);
		}
		(void)server_->reply(client, line::Kind::ok);
		return;
	case Err::invalid:
		(void)server_->reply(client, line::Kind::err, "not_found");
		return;
	default:
		logger_.error("admin: delete_user {} failed: {}", args[1], reason);
		(void)server_->reply(client, line::Kind::err, "io " + reason);
		return;
	}
}

void AdminServer::list_users(LineServer::ClientId client, LineServer::Args /*args*/)
{
	const std::vector<std::string> rows = actions_.list_users();

	(void)server_->reply_rows(client, rows);
}

void AdminServer::shutdown(LineServer::ClientId client, LineServer::Args /*args*/)
{
	logger_.info("admin: shutdown");
	(void)server_->reply(client, line::Kind::ok);
	actions_.shutdown();
}

void AdminServer::quit(LineServer::ClientId client, LineServer::Args /*args*/)
{
	server_->disconnect(client);
}

} // namespace vpn::server
