/**
 * @file admin_server.hpp
 * @brief The admin socket (SRD/docs/10-server-config-and-admin.md §6): parses commands, asks
 *        AdminActions to do them and formats the replies. Runs on the main thread.
 */
#ifndef VPN_SERVER_ADMIN_SERVER_HPP
#define VPN_SERVER_ADMIN_SERVER_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/file_error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/line_server.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/server/user_manager.hpp"
#include "vpn/server/worker_messages.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

/** The numbers of `status`. */
struct AdminStatus
{
	std::string_view state = "RUNNING";
	std::size_t sessions = 0;
	std::size_t max = 0;
	std::size_t pending = 0; /**< Handshakes in progress. */
	std::uint64_t uptime_s = 0;
	std::uint64_t rx_packets = 0;
	std::uint64_t tx_packets = 0;
	std::uint64_t dropped = 0;
};

/** What the admin commands do. The server implements it; tests use a fake. */
class AdminActions
{
public:
	using StatusDone = std::function<void(const AdminStatus&)>;
	using SessionsDone = std::function<void(const std::vector<worker::SessionRow>&)>;

	AdminActions() = default;
	virtual ~AdminActions() = default;
	AdminActions(const AdminActions&) = delete;
	AdminActions& operator=(const AdminActions&) = delete;

	/**
	 * @brief Collects the status, now or later.
	 * @param done Called once on the main loop, unless the server stops first.
	 */
	virtual void query_status(StatusDone done) = 0;

	/**
	 * @brief Collects the open sessions of every worker, now or later.
	 * @param done Called once on the main loop, unless the server stops first.
	 */
	virtual void query_sessions(SessionsDone done) = 0;

	/**
	 * @brief Ends a key's session with ERROR REVOKED + CLOSE. The key stays authorized.
	 * @param key The client's key.
	 * @return false when it has no session.
	 */
	virtual bool kick(const crypto::PublicKey& key) = 0;

	/**
	 * @brief Reads authorized_clients again and gives every worker the new keys.
	 * @param users Receives the number of users.
	 * @param error Receives the first problem.
	 * @return Err::ok, or the error of UserManager::load(); then the old list stays.
	 */
	virtual Err reload(std::size_t& users, FileError& error) = 0;

	/** @brief As UserManager::create_user(), and every worker gets the new key. */
	virtual Err create_user(std::string_view name, CreatedUser& out, std::string& reason) = 0;

	/** @brief As UserManager::delete_user(); the user's live session gets REVOKED. */
	virtual Err delete_user(std::string_view name, std::string& reason) = 0;

	/** @return The rows of `list_users`, without the "ROW " prefix. */
	virtual std::vector<std::string> list_users() = 0;

	/** @brief Starts the termination. The reply OK has already been queued. */
	virtual void shutdown() = 0;
};

/** The command table on a LineServer. */
class AdminServer
{
public:
	static constexpr mode_t SOCKET_MODE = 0600;

	/**
	 * @brief Creates the server without a socket. Throws std::runtime_error when libuv fails.
	 * @param loop The main loop.
	 * @param actions What the commands do. Must outlive the server.
	 * @param logger Where admin actions are logged. Must outlive the server.
	 */
	AdminServer(loop::EventLoop& loop, AdminActions& actions, Logger& logger);

	~AdminServer();
	AdminServer(const AdminServer&) = delete;
	AdminServer& operator=(const AdminServer&) = delete;

	/**
	 * @brief Creates the socket file, mode 0600. Call it before the privilege drop.
	 * @param path The socket path.
	 * @param error Receives a readable message on failure.
	 * @return As LineServer::bind().
	 */
	Err bind(const std::string& path, std::string& error);

	/** @brief Starts serving. @return As LineServer::listen(). */
	Err listen();

	/**
	 * @brief Formats a `status` reply.
	 * @param status The numbers.
	 * @return The text after "OK ".
	 */
	[[nodiscard]] static std::string status_text(const AdminStatus& status);

	/**
	 * @brief Formats one `sessions` row.
	 * @param row The session.
	 * @return The text after "ROW ".
	 */
	[[nodiscard]] static std::string session_text(const worker::SessionRow& row);

private:
	using Run = void (AdminServer::*)(loop::LineServer::ClientId, loop::LineServer::Args);

	/** @brief Wraps a command: checks its number of fields and catches what it throws. */
	loop::LineServer::Handler command(std::size_t fields, Run run);

	void status(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void sessions(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void kick(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void reload(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void create_user(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void delete_user(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void list_users(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void shutdown(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void quit(loop::LineServer::ClientId client, loop::LineServer::Args args);

	AdminActions& actions_;
	Logger& logger_;
	std::shared_ptr<bool> alive_; // late replies check it: the server may be gone
	std::unique_ptr<loop::LineServer> server_;
};

} // namespace vpn::server

#endif // VPN_SERVER_ADMIN_SERVER_HPP
