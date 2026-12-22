/**
 * @file worker_messages.hpp
 * @brief Messages between the server's main thread and each worker (SRD/docs/09-server-architecture.md
 *        §2). One Bridge per worker; main knows which worker an event came from by its bridge.
 */
#ifndef VPN_SERVER_WORKER_MESSAGES_HPP
#define VPN_SERVER_WORKER_MESSAGES_HPP

#include "vpn/control_msg.hpp"
#include "vpn/crypto.hpp"
#include "vpn/hello.hpp"
#include "vpn/loop/bridge.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/server_session.hpp"
#include "vpn/server/session_registry.hpp"
#include "vpn/tun_config.hpp"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace vpn::server::worker
{

// Commands, main → worker.

/** SET_AUTHORIZED: replace the key snapshot. Removed keys' sessions get ERROR REVOKED + CLOSE. */
struct SetAuthorized
{
	AuthorizedKeys keys;
};

/** KICK, or the end of a session that was replaced on another worker. */
struct EndSession
{
	SessionPlace place;
	Ending how = Ending::close;
	ctrl::Code code = ctrl::Code::normal;
};

/** QUERY_STATUS. query is echoed so main can match the replies. */
struct QueryStatus
{
	std::uint64_t query = 0;
};

/** QUERY_SESSIONS. */
struct QuerySessions
{
	std::uint64_t query = 0;
};

/** STOP: CLOSE SHUTDOWN to every session, release the handles, then STOPPED. */
struct Stop
{
};

using Command = std::variant<SetAuthorized, EndSession, QueryStatus, QuerySessions, Stop>;

// Events, worker → main.

struct SessionUp
{
	std::string name;
	TunConfig::Ip4 tun_ip{};
};

struct SessionDown
{
	std::string name;
	ctrl::Code reason = ctrl::Code::normal;
};

/** The same key logged in on this worker, and its old session lives on another one. */
struct Replaced
{
	SessionPlace old_place;
};

struct StatusResult
{
	std::uint64_t query = 0;
	std::size_t sessions = 0;
	std::uint64_t rx_packets = 0; /**< Since the worker started, ended sessions included. */
	std::uint64_t tx_packets = 0;
	std::uint64_t dropped = 0;
};

/** One `sessions` row (SRD/docs/10-server-config-and-admin.md §6). */
struct SessionRow
{
	std::string name;
	crypto::PublicKey key{};
	TunConfig::Ip4 tun_ip{};
	std::optional<TunIp6> tun_ip6;
	std::string peer; /**< ip:port of the channel the client last sent data on. */
	Transport transport = Transport::tcp;
	std::chrono::system_clock::time_point since{};
	std::uint64_t rx_packets = 0;
	std::uint64_t tx_packets = 0;
	PeerInfo client{};
};

struct SessionsResult
{
	std::uint64_t query = 0;
	std::vector<SessionRow> rows;
};

/** The worker can't go on, e.g. a vpns0 read error. Main terminates. */
struct Fatal
{
	std::string reason;
};

/** Sent last, when the worker's loop has nothing left. */
struct Stopped
{
};

using Event = std::variant<SessionUp, SessionDown, Replaced, StatusResult, SessionsResult, Fatal,
                           Stopped>;

} // namespace vpn::server::worker

namespace vpn::server
{

using WorkerBridge = loop::Bridge<worker::Command, worker::Event>;

} // namespace vpn::server

#endif // VPN_SERVER_WORKER_MESSAGES_HPP
