/**
 * @file server_supervisor.hpp
 * @brief The server's main thread (SRD/docs/09-server-architecture.md §7): startup in the order
 *        that the privilege drop needs, the workers, the admin socket, and termination.
 */
#ifndef VPN_SERVER_SERVER_SUPERVISOR_HPP
#define VPN_SERVER_SERVER_SUPERVISOR_HPP

#include "vpn/error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/os/state_file.hpp"
#include "vpn/server/admin_server.hpp"
#include "vpn/server/forwarding.hpp"
#include "vpn/server/handover.hpp"
#include "vpn/server/nat_table.hpp"
#include "vpn/server/server_network_setup.hpp"
#include "vpn/server/server_settings.hpp"
#include "vpn/server/session_registry.hpp"
#include "vpn/server/test_options.hpp"
#include "vpn/server/udp_steering.hpp"
#include "vpn/server/user_manager.hpp"
#include "vpn/server/worker_messages.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/unique_fd.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace vpn::server
{

/** The command line of `vpn-server` (SRD/docs/10-server-config-and-admin.md §8). */
struct ServerOptions
{
	std::string config_path = "/etc/vpnserver/server.conf";
	bool verbose = false; /**< `-v`: log at debug, whatever the config says. */
	TestOptions test;
};

/** Exit codes of `vpn-server`. */
inline constexpr int EXIT_OK = 0;
inline constexpr int EXIT_FAILED = 1;

/** Runs the server on the calling thread, which becomes the main thread. */
class ServerSupervisor final : private AdminActions
{
public:
	static constexpr std::uint64_t STOP_TIMEOUT_MS = 5000;

	/**
	 * @param options The command line.
	 * @param logger The logger. Its level and file follow the config.
	 */
	ServerSupervisor(ServerOptions options, FileLogger& logger);

	~ServerSupervisor() override;
	ServerSupervisor(const ServerSupervisor&) = delete;
	ServerSupervisor& operator=(const ServerSupervisor&) = delete;

	/**
	 * @brief Starts, serves until SIGINT, SIGTERM, `shutdown` or a worker's FATAL, and terminates.
	 *        Call it once.
	 * @return EXIT_OK, or EXIT_FAILED after a startup failure or a FATAL.
	 */
	int run() noexcept;

	/**
	 * @brief `vpn-server --cleanup`: undoes what a crashed run left, then returns.
	 * @param options The command line.
	 * @param logger The logger.
	 * @return EXIT_OK, or EXIT_FAILED when the config can't be read, another server is running or an
	 *         entry couldn't be undone.
	 */
	static int cleanup(const ServerOptions& options, FileLogger& logger) noexcept;

private:
	enum class State
	{
		startup,
		running,
		terminating
	};

	struct StatusQuery
	{
		std::size_t waiting = 0;
		AdminStatus status;
		StatusDone done;
	};

	struct SessionsQuery
	{
		std::size_t waiting = 0;
		std::vector<worker::SessionRow> rows;
		SessionsDone done;
	};

	Err start(std::string& error);
	Err open_network(std::size_t workers, std::string& error);
	Err start_workers(std::size_t workers, std::string& error);
	Err watch_signals(std::string& error);
	void on_event(std::size_t worker, worker::Event event);
	void terminate(int exit_code) noexcept;
	void finish(bool timed_out) noexcept;
	void close_network() noexcept;
	void answer_queries() noexcept;
	void send_authorized();
	[[nodiscard]] AdminStatus base_status() const;

	// AdminActions
	void query_status(StatusDone done) override;
	void query_sessions(SessionsDone done) override;
	bool kick(const crypto::PublicKey& key) override;
	Err reload(std::size_t& users, FileError& error) override;
	Err create_user(std::string_view name, CreatedUser& out, std::string& reason) override;
	Err delete_user(std::string_view name, std::string& reason) override;
	std::vector<std::string> list_users() override;
	void shutdown() override;

	ServerOptions options_;
	FileLogger& logger_;
	ServerSettings settings_;
	State state_ = State::startup;
	int exit_code_ = EXIT_OK;
	bool timed_out_ = false;
	std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
	loop::EventLoop loop_;

	// Startup, in order.
	std::unique_ptr<TlsContext> tls_;
	std::unique_ptr<UserManager> users_;
	UniqueFd lock_;
	std::unique_ptr<os::StateFile> state_file_;
	LinuxServerLinks links_;
	SysctlForwarding forwarding_;
	NftNatTable nat_;
	std::unique_ptr<ServerNetworkSetup> network_;
	bool network_up_ = false;
	bool state_recovered_ = false; // only then may the state file be emptied at the end
	std::unique_ptr<SessionRegistry> registry_;
	SocketGroup tcp_;
	SocketGroup udp_;
	bool udp_gso_ = false; // the UDP sockets send with UDP GSO
	bool udp_gro_ = false; // every UDP socket has UDP_GRO
	std::unique_ptr<AdminServer> admin_;

	// Running.
	std::vector<std::unique_ptr<HandoverQueue>> handovers_;
	std::vector<std::unique_ptr<WorkerBridge>> bridges_;
	std::vector<std::thread> threads_;
	std::size_t stopped_ = 0;
	loop::HandlePtr<uv_signal_t> sigint_;
	loop::HandlePtr<uv_signal_t> sigterm_;
	loop::HandlePtr<uv_timer_t> stop_timer_;
	std::uint64_t next_query_ = 1;
	std::map<std::uint64_t, StatusQuery> status_queries_;
	std::map<std::uint64_t, SessionsQuery> sessions_queries_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_SUPERVISOR_HPP
