#include "vpn/server/server_supervisor.hpp"

#include "vpn/crypto.hpp"
#include "vpn/keyfile.hpp"
#include "vpn/os/privilege.hpp"
#include "vpn/os/sysctl.hpp"
#include "vpn/os/udp_io.hpp"
#include "vpn/server/address_pool.hpp"
#include "vpn/server/server_engine.hpp"
#include "vpn/values.hpp"

#include <algorithm>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fcntl.h>
#include <pwd.h>
#include <format>
#include <iterator>
#include <sys/file.h>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace vpn::server
{

namespace
{

constexpr std::uint64_t MS_PER_MINUTE = 60000;

/** @brief Applies the [logging] settings. -v wins over the level. */
void configure_logger(FileLogger& logger, const ServerSettings& settings, bool verbose,
                      std::string& error, Err& result)
{
	logger.set_level(verbose ? LogLevel::debug : settings.log_level);
	result = Err::ok;
	if (!settings.log_file.empty() && Err::ok != logger.set_file(settings.log_file))
	{
		error = "can't open the log file " + settings.log_file;
		result = Err::io;
	}
}

/** @brief Reads the config, for run() and cleanup(). */
Err read_settings(const ServerOptions& options, FileLogger& logger, ServerSettings& settings,
                  std::string& error)
{
	FileError file_error;

	if (const Err err = load_server_settings(options.config_path, settings, file_error);
	    Err::ok != err)
	{
		error = (0 == file_error.line)
		            ? std::format("{}: {}", options.config_path, file_error.reason)
		            : std::format("{}:{}: {}", options.config_path, file_error.line,
		                          file_error.reason);
		return err;
	}
	Err result = Err::ok;

	configure_logger(logger, settings, options.verbose, error, result);
	return result;
}

/**
 * @brief Takes the single-instance lock: an exclusive flock on `<state_file>.lock`
 *        (SRD/docs/09-server-architecture.md §1).
 */
Err lock_instance(const std::string& state_file, UniqueFd& lock, std::string& error)
{
	const std::string path = state_file + ".lock";
	UniqueFd fd(::open(path.c_str(), O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600));

	if (!fd)
	{
		error = std::format("can't open {}: {}", path, std::strerror(errno));
		return Err::io;
	}
	if (0 != ::flock(fd.get(), LOCK_EX | LOCK_NB))
	{
		error = (EWOULDBLOCK == errno) ? "another vpn-server is running (" + path + " is locked)"
		                               : std::format("can't lock {}: {}", path, std::strerror(errno));
		return (EWOULDBLOCK == errno) ? Err::busy : Err::io;
	}
	lock = std::move(fd);
	return Err::ok;
}

/** @brief Gives a file to a user and its group, e.g. the admin socket to vpnserver. */
Err give_to_user(const std::string& path, const std::string& user, std::string& error)
{
	passwd entry{};
	passwd* found = nullptr;
	std::vector<char> buffer(16384);

	if (0 != ::getpwnam_r(user.c_str(), &entry, buffer.data(), buffer.size(), &found) ||
	    nullptr == found)
	{
		error = "no such user: " + user;
		return Err::invalid;
	}
	if (0 != ::chown(path.c_str(), entry.pw_uid, entry.pw_gid))
	{
		error = std::format("can't give {} to {}: {}", path, user, std::strerror(errno));
		return Err::io;
	}
	return Err::ok;
}

/** @return The keys the workers check logins against. */
AuthorizedKeys authorized_keys(const UserManager& users)
{
	AuthorizedKeys keys;

	for (AuthorizedClient& client : users.clients())
	{
		keys.emplace(client.key, std::move(client.name));
	}
	return keys;
}

} // namespace

ServerSupervisor::ServerSupervisor(ServerOptions options, FileLogger& logger)
    : options_(std::move(options)), logger_(logger), forwarding_(os::Sysctl())
{
}

ServerSupervisor::~ServerSupervisor()
{
	for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
	{
		bridge->events.detach();
	}
	for (std::thread& thread : threads_)
	{
		if (thread.joinable())
		{
			thread.join();
		}
	}
}

int ServerSupervisor::run() noexcept
{
	set_thread_name("main");
	try
	{
		std::string error;

		if (Err::ok != start(error))
		{
			logger_.error("startup failed: {}", error);
			terminate(EXIT_FAILED);
		}
		while (0 != uv_run(loop_.get(), UV_RUN_DEFAULT))
		{
		}
	}
	catch (const std::exception& error)
	{
		logger_.error("main: {}", error.what());
		exit_code_ = EXIT_FAILED;
		timed_out_ = !threads_.empty(); // the workers may still run: don't wait for them
	}
	if (timed_out_)
	{
		close_network();
		logger_.error("exiting without the workers");
		std::_Exit(EXIT_FAILED); // a stuck worker can't be joined
	}
	for (std::thread& thread : threads_)
	{
		thread.join();
	}
	close_network();
	logger_.info("stopped");
	return exit_code_;
}

int ServerSupervisor::cleanup(const ServerOptions& options, FileLogger& logger) noexcept
{
	set_thread_name("main");
	try
	{
		ServerSettings settings;
		std::string error;
		UniqueFd lock;

		if (Err::ok != read_settings(options, logger, settings, error) ||
		    Err::ok != lock_instance(settings.state_file, lock, error))
		{
			logger.error("cleanup: {}", error);
			return EXIT_FAILED;
		}
		os::StateFile state(settings.state_file);
		LinuxServerLinks links;
		SysctlForwarding forwarding{ os::Sysctl() };
		NftNatTable nat;
		ServerNetworkSetup network({ links, forwarding, nat }, state);
		bool recovered = false;

		if (Err::ok != network.recover(recovered, error))
		{
			logger.error("cleanup: {}", error);
			return EXIT_FAILED;
		}
		if (recovered)
		{
			logger.warn("cleanup: recovered from previous crash");
		}
		return EXIT_OK;
	}
	catch (const std::exception& error)
	{
		logger.error("cleanup: {}", error.what());
		return EXIT_FAILED;
	}
}

Err ServerSupervisor::start(std::string& error)
{
	// 1. Root check.
	if (!options_.test.no_root && 0 != ::geteuid())
	{
		error = "vpn-server must start as root";
		return Err::invalid;
	}

	// 2. The config, the host key and authorized_clients.
	if (const Err err = read_settings(options_, logger_, settings_, error); Err::ok != err)
	{
		return err;
	}
	if (const char* const problem = post_quantum_problem(settings_.post_quantum, ml_kem_available());
	    nullptr != problem)
	{
		if (PostQuantum::required == settings_.post_quantum)
		{
			error = problem;
			return Err::invalid;
		}
		logger_.warn("{}", problem);
	}
	crypto::SecretKey seed;
	crypto::PublicKey host_key{};
	const uid_t owner = options_.test.no_root ? ::geteuid() : 0;

	if (const Err err = keyfile::load_seed(settings_.host_key, owner, seed); Err::ok != err)
	{
		error = "can't load the host key " + settings_.host_key;
		return err;
	}
	if (Err::ok == crypto::ed25519_public(seed, host_key))
	{
		tls_ = TlsContext::create(TlsRole::server, seed,
		                          { .post_quantum = settings_.post_quantum });
	}
	if (nullptr == tls_)
	{
		error = "can't set up TLS with the host key";
		return Err::crypto;
	}
	users_ = std::make_unique<UserManager>(settings_, host_key);
	if (FileError file_error; Err::ok != users_->load(file_error))
	{
		error = std::format("{}:{}: {}", settings_.authorized_clients, file_error.line,
		                    file_error.reason);
		return Err::invalid;
	}

	// 3. The instance lock, then crash recovery.
	if (const Err err = lock_instance(settings_.state_file, lock_, error); Err::ok != err)
	{
		return err;
	}
	state_file_ = std::make_unique<os::StateFile>(settings_.state_file);
	network_ = std::make_unique<ServerNetworkSetup>(ServerNetworkOs{ links_, forwarding_, nat_ },
	                                                *state_file_);
	bool recovered = false;
	if (const Err err = network_->recover(recovered, error); Err::ok != err)
	{
		return err;
	}
	state_recovered_ = true;
	if (recovered)
	{
		logger_.warn("recovered from previous crash");
	}
	if (Err::ok != state_file_->keep_open())
	{
		error = "can't open the state file " + settings_.state_file;
		return Err::io;
	}

	// 4. vpns0, forwarding and NAT, the sockets and the admin socket.
	const std::size_t workers = (0 == settings_.workers) ? default_workers() : settings_.workers;

	RegistryLimits limits;
	limits.max_clients = settings_.max_clients;
	limits.handshakes_in_progress = settings_.handshakes_in_progress;
	limits.handshakes_per_ip = settings_.handshakes_per_ip;
	limits.lease_ms = std::uint64_t{ settings_.lease_minutes } * MS_PER_MINUTE;
	registry_ = std::make_unique<SessionRegistry>(limits);
	const std::vector<AuthorizedClient> clients = users_->clients();
	registry_->set_pins(clients);
	if (const Err err = open_network(workers, error); Err::ok != err)
	{
		return err;
	}
	admin_ = std::make_unique<AdminServer>(loop_, static_cast<AdminActions&>(*this), logger_);
	if (const Err err = admin_->bind(settings_.admin_socket, error); Err::ok != err)
	{
		return err;
	}

	// 5. The privilege drop, before any other thread exists. The admin socket goes to the user.
	if (!options_.test.no_root)
	{
		if (const Err err = give_to_user(settings_.admin_socket, settings_.user, error);
		    Err::ok != err)
		{
			return err;
		}
		if (const Err err = os::drop_privileges(settings_.user, error); Err::ok != err)
		{
			return err;
		}
	}

	// 6. The workers, then the admin socket.
	if (const Err err = watch_signals(error); Err::ok != err)
	{
		return err;
	}
	if (const Err err = start_workers(workers, error); Err::ok != err)
	{
		return err;
	}
	if (Err::ok != admin_->listen())
	{
		error = "can't listen on the admin socket";
		return Err::io;
	}
	state_ = State::running;
	logger_.info("running: {} workers, TCP port {}, UDP port {}, {} users", workers, tcp_.port,
	             udp_.port, users_->size());
	return Err::ok;
}

Err ServerSupervisor::open_network(std::size_t workers, std::string& error)
{
	if (!options_.test.no_tun)
	{
		network_up_ = true; // teardown() undoes whatever part was made
		const Routing routing = options_.test.no_root ? Routing::off : Routing::on;

		if (const Err err = network_->setup(settings_, workers, routing, error); Err::ok != err)
		{
			return err;
		}
		for (const std::string& chain : network_->forward_drops())
		{
			logger_.warn("forward chain {} has policy drop: it may drop the clients' traffic",
			             chain);
		}
		if (!network_->offload_error().empty())
		{
			logger_.warn("vpns0 has {} offloads: {}", network_->tun_offload() ? "only TCP" : "no",
			             network_->offload_error());
		}
		else if (network_->tun_offload())
		{
			logger_.info("vpns0 has TCP and UDP offloads");
		}
	}
	if (const Err err = open_socket_group(SocketKind::tcp, settings_.listen, settings_.tcp_port,
	                                      workers, tcp_, error);
	    Err::ok != err)
	{
		return err;
	}
	if (const Err err = open_socket_group(SocketKind::udp, settings_.listen, settings_.udp_port,
	                                      workers, udp_, error);
	    Err::ok != err)
	{
		return err;
	}
	bool big_buffers = true;
	for (const UniqueFd& socket : udp_.sockets)
	{
		big_buffers = os::set_udp_buffers(socket.get(), os::UDP_SOCKET_BUFFER) && big_buffers;
	}
	if (!big_buffers)
	{
		logger_.warn("the UDP sockets have buffers under {} bytes: bursts may be dropped",
		             os::UDP_SOCKET_BUFFER);
	}
	udp_gso_ = settings_.udp_offload && os::udp_gso_supported(udp_.sockets.front().get());
	udp_gro_ = settings_.udp_offload;
	for (const UniqueFd& socket : udp_.sockets)
	{
		udp_gro_ = udp_gro_ && os::enable_udp_gro(socket.get());
	}
	if (udp_gso_ && udp_gro_)
	{
		logger_.info("the UDP sockets have GSO and GRO");
	}
	else if (settings_.udp_offload)
	{
		logger_.warn("the UDP sockets have no {}: datagrams go through the kernel one by one",
		             udp_gso_ ? "GRO" : (udp_gro_ ? "GSO" : "GSO or GRO"));
	}
	return Err::ok;
}

Err ServerSupervisor::watch_signals(std::string& error)
{
	for (auto* const handle : { &sigint_, &sigterm_ })
	{
		const int number = (handle == &sigint_) ? SIGINT : SIGTERM;

		*handle = loop::make_handle<uv_signal_t>([this](uv_signal_t* made)
		                                         { return uv_signal_init(loop_.get(), made); });
		if (nullptr == *handle)
		{
			error = "can't watch signals";
			return Err::io;
		}
		(*handle)->data = this;
		if (0 != uv_signal_start(
		             handle->get(),
		             [](uv_signal_t* caught, int caught_number) noexcept
		             {
			             auto* const self = static_cast<ServerSupervisor*>(caught->data);

			             self->logger_.info("{}: terminating", (SIGINT == caught_number) ? "SIGINT" : "SIGTERM");
			             self->terminate(EXIT_OK);
		             },
		             number))
		{
			error = "can't watch signals";
			return Err::io;
		}
	}
	return Err::ok;
}

Err ServerSupervisor::start_workers(std::size_t workers, std::string& error)
{
	const std::vector<int> queues = network_->queue_fds();
	const AuthorizedKeys keys = authorized_keys(*users_);
	SessionNetwork network{ settings_.subnet, settings_.mtu, std::nullopt, settings_.dns_servers };

	if (settings_.ipv6_enabled)
	{
		network.subnet6 = settings_.subnet6;
	}
	for (std::size_t i = 0; workers > i; ++i)
	{
		handovers_.push_back(std::make_unique<HandoverQueue>());
		bridges_.push_back(std::make_unique<WorkerBridge>());
		if (Err::ok != bridges_.back()->events.attach(loop_, [this, i](worker::Event event)
		                                              { on_event(i, std::move(event)); }))
		{
			error = "can't attach a worker bridge";
			return Err::io;
		}
	}
	for (std::size_t i = 0; workers > i; ++i)
	{
		EngineSetup setup{ static_cast<std::uint8_t>(i),
			               tcp_.sockets[i].get(),
			               udp_.sockets[i].get(),
			               (i < queues.size()) ? queues[i] : -1,
			               network,
			               settings_.allow_client_to_client,
			               keys,
			               options_.test,
			               !options_.test.no_tun && network_->tun_offload(),
			               udp_gso_,
			               udp_gro_,
			               settings_.udp_rate_mbit };

		try
		{
			threads_.emplace_back(
			    [this, i, setup = std::move(setup)]() mutable noexcept
			    {
				    WorkerBridge& bridge = *bridges_[i];

				    try
				    {
					    ServerEngine engine(std::move(setup),
					                        { logger_, *tls_, *registry_, handovers_, bridge });

					    engine.run();
				    }
				    catch (const std::exception& failure)
				    {
					    try
					    {
						    (void)bridge.events.send(worker::Fatal{ failure.what() });
						    (void)bridge.events.send(worker::Stopped{});
					    }
					    catch (const std::exception&)
					    {
						    std::_Exit(EXIT_FAILED); // main would wait for STOPPED forever
					    }
				    }
			    });
		}
		catch (const std::system_error&)
		{
			error = "can't start a worker thread";
			return Err::io;
		}
	}
	return Err::ok;
}

void ServerSupervisor::on_event(std::size_t worker, worker::Event event)
{
	try
	{
		std::visit(
		    [this, worker](auto& body)
		    {
			    using Body = std::decay_t<decltype(body)>;

			    if constexpr (std::is_same_v<Body, worker::SessionUp>)
			    {
				    logger_.info("session up: {} {}", body.name, values::to_text(body.tun_ip));
			    }
			    else if constexpr (std::is_same_v<Body, worker::SessionDown>)
			    {
				    logger_.info("session down: {} ({})", body.name, ctrl::to_string(body.reason));
			    }
			    else if constexpr (std::is_same_v<Body, worker::Replaced>)
			    {
				    if (body.old_place.worker < bridges_.size())
				    {
					    (void)bridges_[body.old_place.worker]->commands.send(
					        worker::EndSession{ body.old_place, Ending::close, ctrl::Code::normal });
				    }
			    }
			    else if constexpr (std::is_same_v<Body, worker::StatusResult>)
			    {
				    const auto found = status_queries_.find(body.query);

				    if (status_queries_.end() == found)
				    {
					    return;
				    }
				    StatusQuery& query = found->second;

				    query.status.rx_packets += body.rx_packets;
				    query.status.tx_packets += body.tx_packets;
				    query.status.dropped += body.dropped;
				    if (0 == --query.waiting)
				    {
					    const StatusQuery done = std::move(query);

					    status_queries_.erase(found);
					    done.done(done.status);
				    }
			    }
			    else if constexpr (std::is_same_v<Body, worker::SessionsResult>)
			    {
				    const auto found = sessions_queries_.find(body.query);

				    if (sessions_queries_.end() == found)
				    {
					    return;
				    }
				    SessionsQuery& query = found->second;

				    std::ranges::move(body.rows, std::back_inserter(query.rows));
				    if (0 == --query.waiting)
				    {
					    const SessionsQuery done = std::move(query);

					    sessions_queries_.erase(found);
					    done.done(done.rows);
				    }
			    }
			    else if constexpr (std::is_same_v<Body, worker::Fatal>)
			    {
				    logger_.error("fatal: {}", body.reason);
				    terminate(EXIT_FAILED);
			    }
			    else
			    {
				    static_assert(std::is_same_v<Body, worker::Stopped>);
				    logger_.debug("worker {} stopped", worker);
				    if (threads_.size() == ++stopped_)
				    {
					    finish(false);
				    }
			    }
		    },
		    event);
	}
	catch (const std::exception& error)
	{
		logger_.error("main: handling a worker event failed: {}", error.what());
	}
}

void ServerSupervisor::terminate(int exit_code) noexcept
{
	if (State::terminating == state_)
	{
		return;
	}
	state_ = State::terminating;
	exit_code_ = exit_code;

	// 1. No worker wakes another one from now on.
	for (const std::unique_ptr<HandoverQueue>& queue : handovers_)
	{
		queue->close();
	}
	// 2. STOP to every worker, and wait for every STOPPED for at most 5 s.
	for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
	{
		try
		{
			(void)bridge->commands.send(worker::Stop{});
		}
		catch (const std::exception& error)
		{
			// The timeout covers that worker.
			logger_.error("can't send STOP to a worker: {}", error.what());
		}
	}
	answer_queries();
	if (threads_.empty() || threads_.size() == stopped_)
	{
		finish(false);
		return;
	}
	stop_timer_ = loop::make_handle<uv_timer_t>([this](uv_timer_t* timer)
	                                            { return uv_timer_init(loop_.get(), timer); });
	if (nullptr == stop_timer_)
	{
		finish(true);
		return;
	}
	stop_timer_->data = this;
	(void)uv_timer_start(
	    stop_timer_.get(),
	    [](uv_timer_t* timer) noexcept
	    {
		    auto* const self = static_cast<ServerSupervisor*>(timer->data);

		    self->logger_.error("the workers didn't stop within {} ms", STOP_TIMEOUT_MS);
		    self->finish(true);
	    },
	    STOP_TIMEOUT_MS, 0);
}

void ServerSupervisor::finish(bool timed_out) noexcept
{
	timed_out_ = timed_out;
	answer_queries();
	stop_timer_.reset();
	sigint_.reset();
	sigterm_.reset();
	admin_.reset();
	for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
	{
		bridge->events.detach();
	}
}

void ServerSupervisor::close_network() noexcept
{
	// 3. Teardown, then an empty state file.
	if (network_up_)
	{
		std::string error;

		network_up_ = false;
		if (Err::ok != network_->teardown(error))
		{
			logger_.error("teardown: {} (vpn-server --cleanup finishes it)", error);
			return;
		}
	}
	if (state_recovered_ && Err::ok != state_file_->clear())
	{
		logger_.error("can't empty the state file {}", settings_.state_file);
	}
}

void ServerSupervisor::answer_queries() noexcept
{
	// The workers answer nothing after STOP: reply with what has arrived.
	try
	{
		auto statuses = std::move(status_queries_);
		auto sessions = std::move(sessions_queries_);

		status_queries_.clear();
		sessions_queries_.clear();
		for (auto& [id, query] : statuses)
		{
			query.status.state = "TERMINATING";
			query.done(query.status);
		}
		for (auto& [id, query] : sessions)
		{
			query.done(query.rows);
		}
	}
	catch (const std::exception& error)
	{
		logger_.error("main: answering admin queries failed: {}", error.what());
	}
}

void ServerSupervisor::send_authorized()
{
	const AuthorizedKeys keys = authorized_keys(*users_);
	const std::vector<AuthorizedClient> clients = users_->clients();

	registry_->set_pins(clients);
	for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
	{
		(void)bridge->commands.send(worker::SetAuthorized{ keys });
	}
}

AdminStatus ServerSupervisor::base_status() const
{
	AdminStatus status;

	status.state = (State::running == state_) ? "RUNNING" : "TERMINATING";
	status.sessions = registry_->session_count();
	status.max = settings_.max_clients;
	status.pending = registry_->handshake_count();
	status.uptime_s = static_cast<std::uint64_t>(
	    std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - started_)
	        .count());
	return status;
}

void ServerSupervisor::query_status(StatusDone done)
{
	const std::uint64_t id = next_query_++;
	StatusQuery query{ 0, base_status(), std::move(done) };

	if (State::running == state_)
	{
		for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
		{
			if (Err::ok == bridge->commands.send(worker::QueryStatus{ id }))
			{
				++query.waiting;
			}
		}
	}
	if (0 == query.waiting)
	{
		query.done(query.status);
		return;
	}
	status_queries_.emplace(id, std::move(query));
}

void ServerSupervisor::query_sessions(SessionsDone done)
{
	const std::uint64_t id = next_query_++;
	SessionsQuery query{ 0, {}, std::move(done) };

	if (State::running == state_)
	{
		for (const std::unique_ptr<WorkerBridge>& bridge : bridges_)
		{
			if (Err::ok == bridge->commands.send(worker::QuerySessions{ id }))
			{
				++query.waiting;
			}
		}
	}
	if (0 == query.waiting)
	{
		query.done(query.rows);
		return;
	}
	sessions_queries_.emplace(id, std::move(query));
}

bool ServerSupervisor::kick(const crypto::PublicKey& key)
{
	const std::optional<SessionPlace> place = registry_->find(key);

	if (!place || bridges_.size() <= place->worker)
	{
		return false;
	}
	return Err::ok == bridges_[place->worker]->commands.send(
	                      worker::EndSession{ *place, Ending::error, ctrl::Code::revoked });
}

Err ServerSupervisor::reload(std::size_t& users, FileError& error)
{
	if (const Err err = users_->load(error); Err::ok != err)
	{
		return err;
	}
	send_authorized();
	users = users_->size();
	return Err::ok;
}

Err ServerSupervisor::create_user(std::string_view name, CreatedUser& out, std::string& reason)
{
	if (const Err err = users_->create_user(name, std::chrono::system_clock::now(), out, reason);
	    Err::ok != err)
	{
		return err;
	}
	send_authorized();
	return Err::ok;
}

Err ServerSupervisor::delete_user(std::string_view name, std::string& reason)
{
	if (const Err err = users_->delete_user(name, reason); Err::ok != err)
	{
		return err;
	}
	send_authorized();
	return Err::ok;
}

std::vector<std::string> ServerSupervisor::list_users()
{
	return users_->list_rows(
	    [this](const crypto::PublicKey& key) -> std::optional<TunConfig::Ip4>
	    {
		    const std::optional<SessionPlace> place = registry_->find(key);

		    if (!place)
		    {
			    return std::nullopt;
		    }
		    return client_ip(settings_.subnet, place->slot);
	    });
}

void ServerSupervisor::shutdown()
{
	terminate(EXIT_OK);
}

} // namespace vpn::server
