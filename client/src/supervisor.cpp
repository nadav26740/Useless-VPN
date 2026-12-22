#include "vpn/client/supervisor.hpp"

#include "vpn/client/net_engine.hpp"
#include "vpn/values.hpp"

#include <csignal>
#include <cstdlib>
#include <exception>
#include <format>
#include <stdexcept>
#include <system_error>
#include <type_traits>
#include <unistd.h>
#include <utility>
#include <variant>

namespace vpn::client
{

namespace
{

constexpr std::string_view UDP_ENABLED = "tunnel.udp_enabled";

/** @return The folder of a path, with its slash, or "" for a bare name. */
std::string folder_of(const std::string& path)
{
	const std::size_t slash = path.rfind('/');

	return (std::string::npos == slash) ? std::string() : path.substr(0, slash + 1);
}

} // namespace

ClientSystem linux_system(const Settings& settings, const std::string& resolv_conf)
{
	ClientSystem system;

	system.tun = std::make_unique<LinuxTun>();
	system.routes = std::make_unique<NetlinkRoutes>();
	system.dns = std::make_unique<ResolvConfDns>(resolv_conf,
	                                             folder_of(settings.state_file) + "resolv.conf.bak");
	system.kill_switch = std::make_unique<NftKillSwitch>();
	return system;
}

Supervisor::Supervisor(ClientOptions options, const ClientPlatform& platform, FileLogger& logger)
    : options_(std::move(options)), platform_(platform), logger_(logger), config_(options_.config_path)
{
}

Supervisor::~Supervisor()
{
	bridge_.events.detach();
	if (net_thread_.joinable())
	{
		net_thread_.join();
	}
}

int Supervisor::run() noexcept
{
	set_thread_name("main");
	try
	{
		std::string error;

		if (Err::ok != start(error))
		{
			logger_.error("startup failed: {}", error);
			terminate(EXIT_FAILED, "startup failed", ctrl::Code::internal);
		}
		loop_.run();
	}
	catch (const std::exception& error)
	{
		logger_.error("main: {}", error.what());
		exit_code_ = EXIT_FAILED;
		timed_out_ = net_running_; // the network thread may still run: don't wait for it
	}
	if (timed_out_)
	{
		close_network();
		logger_.error("exiting without the network thread");
		std::_Exit(EXIT_FAILED); // a stuck thread can't be joined
	}
	if (net_thread_.joinable())
	{
		net_thread_.join();
	}
	close_network();
	logger_.info("stopped: {}", reason_);
	return exit_code_;
}

Err Supervisor::start(std::string& error)
{
	// 2. Privileges: root or CAP_NET_ADMIN now, a writable resolv.conf once the config is known.
	if (platform_.check_privileges && Err::ok != check_privileges(Settings{}, platform_.resolv_conf))
	{
		error = "requires root or CAP_NET_ADMIN";
		return Err::invalid;
	}
	// 3. The config.
	FileError file_error;

	if (const Err err = settings_.load(file_error); Err::ok != err)
	{
		error = (0 == file_error.line)
		            ? std::format("{}: {}", options_.config_path, file_error.reason)
		            : std::format("{}:{}: {}", options_.config_path, file_error.line,
		                          file_error.reason);
		return err;
	}
	const Settings& settings = settings_.settings();

	if (platform_.check_privileges && Err::ok != check_privileges(settings, platform_.resolv_conf))
	{
		error = "requires root or CAP_NET_ADMIN, and a writable " + platform_.resolv_conf;
		return Err::invalid;
	}
	logger_.set_level(options_.verbose ? LogLevel::debug : settings.log_level);
	if (!settings.log_file.empty() && Err::ok != logger_.set_file(settings.log_file))
	{
		error = "can't open the log file " + settings.log_file;
		return Err::io;
	}
	if (const char* const problem = post_quantum_problem(settings.post_quantum, ml_kem_available());
	    nullptr != problem)
	{
		if (PostQuantum::required == settings.post_quantum)
		{
			error = problem;
			return Err::invalid;
		}
		logger_.warn("{}", problem);
	}
	// 4. Signals, timers and the control socket.
	if (const Err err = watch_signals(error); Err::ok != err)
	{
		return err;
	}
	backoff_timer_ = make_timer();
	stop_timer_ = make_timer();
	if (nullptr == backoff_timer_ || nullptr == stop_timer_)
	{
		error = "can't make a timer";
		return Err::io;
	}
	control_ = std::make_unique<ControlServer>(loop_, static_cast<ControlActions&>(*this), logger_);
	if (const Err err = control_->open(settings.control_socket, settings.control_socket_group, error); Err::ok != err)
	{
		return err;
	}
	if (1 == ::isatty(STDIN_FILENO))
	{
		tty_prompt_ = std::make_unique<TtyPrompt>(loop_, STDIN_FILENO, STDERR_FILENO);
		prompt_ = tty_prompt_.get();
	}
	else
	{
		socket_prompt_ =
		    std::make_unique<ControlSocketPrompt>([this](std::string_view text) { broadcast(text); });
		prompt_ = socket_prompt_.get();
	}
	known_hosts_ = std::make_unique<KnownHostsStore>(settings.known_hosts);
	// 5. What a crashed run left.
	system_ = platform_.system(settings, platform_.resolv_conf);
	state_file_ = std::make_unique<os::StateFile>(settings.state_file);
	network_ = std::make_unique<NetworkSetup>(
	    NetworkOs{ *system_.tun, *system_.routes, *system_.dns, *system_.kill_switch }, *state_file_);

	bool recovered = false;

	if (const Err err = network_->recover(recovered, error); Err::ok != err)
	{
		network_.reset(); // don't undo again at exit: the state file keeps what failed
		return err;
	}
	if (recovered)
	{
		logger_.warn("recovered from previous crash");
	}
	// 6. and 7.
	if (const Err err = start_network(error); Err::ok != err)
	{
		return err;
	}
	connect();
	return Err::ok;
}

Err Supervisor::watch_signals(std::string& error)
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
			             auto* const self = static_cast<Supervisor*>(caught->data);
			             const char* const name = (SIGINT == caught_number) ? "SIGINT" : "SIGTERM";

			             self->logger_.info("{}: terminating", name);
			             self->terminate(EXIT_OK, name, ctrl::Code::normal);
		             },
		             number))
		{
			error = "can't watch signals";
			return Err::io;
		}
	}
	return Err::ok;
}

loop::HandlePtr<uv_timer_t> Supervisor::make_timer()
{
	loop::HandlePtr<uv_timer_t> timer = loop::make_handle<uv_timer_t>(
	    [this](uv_timer_t* made) { return uv_timer_init(loop_.get(), made); });

	if (nullptr != timer)
	{
		timer->data = this;
	}
	return timer;
}

Err Supervisor::start_network(std::string& error)
{
	if (Err::ok != bridge_.events.attach(loop_, [this](net::Event event)
	                                     { on_event(std::move(event)); }))
	{
		error = "can't attach the network bridge";
		return Err::io;
	}
	try
	{
		net_thread_ = std::thread(
		    [this]() noexcept
		    {
			    set_thread_name("net");
			    try
			    {
				    loop::EventLoop loop;
				    NetEngine engine(loop, bridge_, logger_, platform_.timings);

				    if (Err::ok != engine.start())
				    {
					    throw std::runtime_error("the network thread can't take commands");
				    }
				    loop.run();
			    }
			    catch (const std::exception& failure)
			    {
				    try
				    {
					    (void)bridge_.events.send(net::Fatal{ failure.what() });
					    (void)bridge_.events.send(net::Stopped{});
				    }
				    catch (const std::exception&)
				    {
					    std::_Exit(EXIT_FAILED); // main would wait for STOPPED until the timeout
				    }
			    }
		    });
	}
	catch (const std::system_error&)
	{
		error = "can't start the network thread";
		return Err::io;
	}
	net_running_ = true;
	return Err::ok;
}

void Supervisor::connect()
{
	const Settings& settings = settings_.settings();
	std::optional<crypto::PublicKey> host_key;

	if (Err::ok != known_hosts_->lookup(settings.server_ip, host_key))
	{
		logger_.error("can't read {}", settings.known_hosts);
		terminate(EXIT_FAILED, "known_hosts is unreadable", ctrl::Code::normal);
		return;
	}
	set_state(ClientState::connecting);
	logger_.info("connecting to {}", values::to_text(settings.server_ip));
	send(net::Connect{ settings, ::geteuid(), host_key });
}

void Supervisor::on_event(net::Event event)
{
	guarded(
	    [&]
	    {
		    std::visit(
		        [this](const auto& body)
		        {
			        using Body = std::decay_t<decltype(body)>;

			        if constexpr (std::is_same_v<Body, net::FingerprintRequest>)
			        {
				        on_fingerprint(body);
			        }
			        else if constexpr (std::is_same_v<Body, net::SessionEstablished>)
			        {
				        on_established(body);
			        }
			        else if constexpr (std::is_same_v<Body, net::SettingResult>)
			        {
				        on_setting_result(body);
			        }
			        else if constexpr (std::is_same_v<Body, net::TransportChanged>)
			        {
				        on_transport(body);
			        }
			        else if constexpr (std::is_same_v<Body, net::Stats>)
			        {
				        on_stats(body);
			        }
			        else if constexpr (std::is_same_v<Body, net::ConnectionLost>)
			        {
				        on_lost(body.reason);
			        }
			        else if constexpr (std::is_same_v<Body, net::Fatal>)
			        {
				        logger_.error("fatal: {}", body.reason);
				        terminate(EXIT_FAILED, body.reason, ctrl::Code::normal);
			        }
			        else
			        {
				        on_stopped();
			        }
		        },
		        event);
	    });
}

void Supervisor::on_fingerprint(const net::FingerprintRequest& request)
{
	if (ClientState::terminating == state_)
	{
		return;
	}
	const TunConfig::Ip4 server = request.server_ip;
	const crypto::PublicKey key = request.server_pub;

	logger_.info("{} is not in known_hosts: asking about its key", values::to_text(server));
	if (Err::ok != prompt_->ask(server, key, [this, server, key](bool accepted)
	                            { guarded([&] { on_answer(server, key, accepted); }); }))
	{
		terminate(EXIT_FAILED, "can't ask about the server's key", ctrl::Code::normal);
	}
}

void Supervisor::on_answer(const TunConfig::Ip4& server, const crypto::PublicKey& key, bool accepted)
{
	if (!accepted)
	{
		logger_.info("the key of {} was rejected", values::to_text(server));
		terminate(EXIT_FAILED, "fingerprint rejected", ctrl::Code::normal);
		return;
	}
	switch (known_hosts_->accept(server, key))
	{
	case Err::ok:
		logger_.info("{} is now trusted", values::to_text(server));
		connect();
		return;
	case Err::busy: // known_hosts got another key while the question was open
	{
		std::optional<crypto::PublicKey> known;

		if (Err::ok == known_hosts_->lookup(server, known) && known)
		{
			logger_.error("{}", host_key_changed_text(server, *known, key));
		}
		else
		{
			logger_.error("known_hosts has another key for {}", values::to_text(server));
		}
		terminate(EXIT_FAILED, "HOST KEY CHANGED", ctrl::Code::normal);
		return;
	}
	default:
		logger_.error("can't save {}", settings_.settings().known_hosts);
		terminate(EXIT_FAILED, "known_hosts is unwritable", ctrl::Code::normal);
		return;
	}
}

void Supervisor::on_established(const net::SessionEstablished& established)
{
	if (ClientState::terminating == state_)
	{
		return;
	}
	set_state(ClientState::network_setup);

	std::string error;

	if (Err::ok != network_->setup(settings_.settings(), established.config, error))
	{
		logger_.error("network setup: {}", error);
		terminate(EXIT_FAILED, "network setup failed", ctrl::Code::internal);
		return;
	}
	if (!network_->offload_error().empty())
	{
		logger_.warn("tun0 has {} offloads: {}", network_->tun_offload() ? "only TCP" : "no",
		             network_->offload_error());
	}
	else if (network_->tun_offload())
	{
		logger_.debug("tun0 has TCP and UDP offloads");
	}
	tun_ = established.config;
	transport_ = established.transport;
	peer_ = established.server;
	send(net::StartData{ network_->tun_fd(), network_->tun_offload() });
	backoff_.reset();
	set_state(ClientState::running);
}

void Supervisor::on_setting_result(const net::SettingResult& result)
{
	if (!pending_set_)
	{
		return; // answered already, when the connection was lost
	}
	PendingSet pending = std::move(*pending_set_);
	SetReply reply;

	pending_set_.reset();
	if (!result.applied)
	{
		reply = { SetReply::Kind::rejected, result.reason };
		logger_.info("setting {} rejected: {}", pending.key, result.reason);
		broadcast(std::format("setting {} rejected {}", pending.key, result.reason));
	}
	else if (std::string reason; Err::ok != settings_.apply(pending.key, pending.value, reason))
	{
		// The session switched, but the next one starts from the old value.
		logger_.error("can't save {}: {}", pending.key, reason);
		reply = { SetReply::Kind::invalid, reason };
	}
	else
	{
		logger_.info("setting {} = {}", pending.key, pending.value);
		broadcast(std::format("setting {} applied", pending.key));
	}
	pending.done(reply);
}

void Supervisor::on_transport(const net::TransportChanged& changed)
{
	if (ClientState::running != state_)
	{
		return;
	}
	transport_ = changed.transport;
	logger_.info("transport {}: {}", to_string(changed.transport), changed.reason);
	broadcast(std::format("transport {} {}", to_string(changed.transport), changed.reason));
}

void Supervisor::on_stats(const net::Stats& stats)
{
	counters_ = stats.counters;

	const auto found = status_queries_.find(stats.query);

	if (status_queries_.end() == found)
	{
		return;
	}
	const StatusDone done = std::move(found->second);

	status_queries_.erase(found);
	done(status());
}

void Supervisor::on_lost(std::string_view reason)
{
	if (ClientState::reconnecting == state_ || ClientState::terminating == state_)
	{
		return;
	}
	lost_reason_ = reason;
	++reconnects_;
	transport_.reset();
	prompt_->cancel();
	if (pending_set_)
	{
		const SetDone done = std::move(pending_set_->done);

		pending_set_.reset();
		done({ SetReply::Kind::rejected, "connection lost" });
	}
	set_state(ClientState::reconnecting);
	waiting_ = Waiting::reconnect;
	send(net::Stop{ false, ctrl::Code::normal });
}

void Supervisor::on_stopped()
{
	const Waiting waiting = waiting_;

	waiting_ = Waiting::nothing;
	if (Waiting::termination == waiting)
	{
		finish(false);
		return;
	}
	if (Waiting::reconnect != waiting)
	{
		return;
	}
	// §4.4: the kill switch keeps tun0, the routes and DNS, so nothing leaks while reconnecting.
	const Settings& settings = settings_.settings();
	std::string error;

	if (Err::ok != network_->teardown(settings.kill_switch, error))
	{
		logger_.error("teardown: {}", error);
	}
	if (!settings.kill_switch)
	{
		tun_.reset();
	}
	const std::uint64_t delay = backoff_.next_delay_ms();

	logger_.info("reconnecting in {} ms ({})", delay, lost_reason_);
	broadcast(std::format("reconnect {} {}", delay, lost_reason_));
	(void)uv_timer_start(
	    backoff_timer_.get(),
	    [](uv_timer_t* timer) noexcept
	    {
		    auto* const self = static_cast<Supervisor*>(timer->data);

		    self->guarded([self] { self->connect(); });
	    },
	    delay, 0);
}

void Supervisor::set_state(ClientState state)
{
	if (state == state_)
	{
		return;
	}
	state_ = state;
	if (ClientState::running == state)
	{
		running_since_ = std::chrono::system_clock::now();
	}
	logger_.info("state {}", to_string(state));
	broadcast(std::format("state {}", to_string(state)));
}

void Supervisor::broadcast(std::string_view text)
{
	if (nullptr != control_)
	{
		control_->broadcast(text);
	}
}

void Supervisor::send(net::Command command)
{
	if (Err::ok != bridge_.commands.send(std::move(command)))
	{
		throw std::runtime_error("the network thread is gone");
	}
}

void Supervisor::guarded(const std::function<void()>& action) noexcept
{
	try
	{
		action();
	}
	catch (const std::exception& error)
	{
		logger_.error("main: {}", error.what());
		terminate(EXIT_FAILED, "internal error", ctrl::Code::internal);
	}
}

void Supervisor::terminate(int exit_code, std::string_view reason, ctrl::Code code) noexcept
{
	if (ClientState::terminating == state_)
	{
		return; // §4.5 runs once
	}
	exit_code_ = exit_code;
	try
	{
		reason_ = reason;
		set_state(ClientState::terminating);
		if (nullptr != backoff_timer_)
		{
			(void)uv_timer_stop(backoff_timer_.get());
		}
		if (nullptr != prompt_)
		{
			prompt_->cancel();
		}
		pending_set_.reset();
		answer_status_queries();
	}
	catch (const std::exception& error)
	{
		logger_.error("terminating: {}", error.what());
	}
	if (nullptr == stop_timer_)
	{
		finish(false); // startup failed early: nothing runs yet
		return;
	}
	std::uint64_t timeout = 0; // finish on the next loop turn, outside the caller

	try
	{
		if (net_running_ && Err::ok == bridge_.commands.send(net::Stop{ true, code }))
		{
			waiting_ = Waiting::termination;
			timeout = STOP_TIMEOUT_MS;
		}
	}
	catch (const std::exception& error)
	{
		logger_.error("can't send STOP: {}", error.what()); // the timeout covers it
		waiting_ = Waiting::termination;
		timeout = STOP_TIMEOUT_MS;
	}
	(void)uv_timer_start(
	    stop_timer_.get(),
	    [](uv_timer_t* timer) noexcept
	    {
		    auto* const self = static_cast<Supervisor*>(timer->data);
		    const bool stuck = Waiting::termination == self->waiting_;

		    if (stuck)
		    {
			    self->logger_.error("the network thread didn't stop within {} ms", STOP_TIMEOUT_MS);
		    }
		    self->finish(stuck);
	    },
	    timeout, 0);
}

void Supervisor::finish(bool timed_out) noexcept
{
	timed_out_ = timed_out;
	waiting_ = Waiting::nothing;
	if (!timed_out && net_thread_.joinable())
	{
		try
		{
			net_thread_.join(); // 3. it has sent STOPPED, so it is ending
			net_running_ = false;
		}
		catch (const std::system_error& error)
		{
			logger_.error("can't join the network thread: {}", error.what());
			timed_out_ = true;
		}
	}
	if (!timed_out_)
	{
		close_network(); // 4.
	}
	try
	{
		answer_status_queries();
	}
	catch (const std::exception& error)
	{
		logger_.error("status: {}", error.what());
	}
	pending_set_.reset();
	stop_timer_.reset();
	backoff_timer_.reset();
	sigint_.reset();
	sigterm_.reset();
	prompt_ = nullptr;
	tty_prompt_.reset();
	socket_prompt_.reset();
	control_.reset(); // 5.
	bridge_.events.detach();
}

void Supervisor::close_network() noexcept
{
	if (nullptr == network_)
	{
		return;
	}
	try
	{
		std::string error;

		if (Err::ok != network_->teardown(false, error))
		{
			logger_.error("teardown: {} (the next start finishes it)", error);
		}
	}
	catch (const std::exception& error)
	{
		logger_.error("teardown: {}", error.what());
	}
	network_.reset();
}

void Supervisor::answer_status_queries()
{
	std::map<std::uint64_t, StatusDone> queries = std::move(status_queries_);

	status_queries_.clear();
	for (const auto& [query, done] : queries)
	{
		done(status());
	}
}

Err Supervisor::apply_locally(const SettingDescriptor& setting, std::string& error)
{
	const Settings& settings = settings_.settings();
	const std::string name = setting.name();

	if ("tunnel.dns_servers" == name)
	{
		return network_->apply_dns(settings, error);
	}
	if ("tunnel.kill_switch" == name)
	{
		return network_->apply_kill_switch(settings, error);
	}
	if ("logging.level" == name)
	{
		logger_.set_level(options_.verbose ? LogLevel::debug : settings.log_level);
		return Err::ok;
	}
	// tunnel.udp_silent_drop and tunnel.rekey_interval_s live on the network thread.
	if (net_running_ && ClientState::terminating != state_)
	{
		send(net::ApplySetting{ name, setting.format(settings) });
	}
	return Err::ok;
}

ClientStatus Supervisor::status() const
{
	ClientStatus status;

	status.state = state_;
	if (ClientState::running == state_)
	{
		status.transport = transport_;
		status.since = running_since_;
		status.peer = peer_;
	}
	if (nullptr != network_ && network_->active())
	{
		status.tun = tun_;
	}
	status.server = settings_.settings().server_ip;
	status.counters = counters_;
	status.reconnects = reconnects_;
	return status;
}

void Supervisor::query_status(StatusDone done)
{
	if (!net_running_ || ClientState::terminating == state_)
	{
		done(status());
		return;
	}
	const std::uint64_t query = next_query_++;

	status_queries_.emplace(query, std::move(done));
	if (Err::ok != bridge_.commands.send(net::QueryStats{ query }))
	{
		answer_status_queries();
	}
}

Err Supervisor::get(std::string_view key, std::string& value)
{
	return settings_.get(key, value);
}

void Supervisor::set(std::string_view key, std::string_view value, SetDone done)
{
	std::string reason;
	const SettingDescriptor* const setting = settings_.check(key, value, reason);

	if (nullptr == setting)
	{
		done({ SetReply::Kind::invalid, reason });
		return;
	}
	if (setting->needs_server) // §4.3: tunnel.udp_enabled replies after SETTING_RESULT
	{
		if (ClientState::running != state_)
		{
			done({ SetReply::Kind::not_connected, {} });
			return;
		}
		if (pending_set_)
		{
			done({ SetReply::Kind::busy, {} });
			return;
		}
		pending_set_ = PendingSet{ std::string(key), std::string(value), std::move(done) };
		send(net::ApplySetting{ std::string(UDP_ENABLED), std::string(value) });
		return;
	}
	if (Err::ok != settings_.apply(key, value, reason))
	{
		done({ SetReply::Kind::invalid, reason });
		return;
	}
	logger_.info("setting {} = {}", key, value);
	if (std::string error; Err::ok != apply_locally(*setting, error))
	{
		logger_.error("setting {}: {}", key, error);
		done({ SetReply::Kind::invalid, error });
		return;
	}
	done({ SetReply::Kind::ok, {} });
}

Err Supervisor::fingerprint(bool accept)
{
	if (nullptr == socket_prompt_ || prompt_ != socket_prompt_.get())
	{
		return Err::again; // the question is on the terminal
	}
	return socket_prompt_->answer(accept);
}

std::optional<std::string> Supervisor::pending_event() const
{
	if (nullptr == socket_prompt_)
	{
		return std::nullopt;
	}
	return socket_prompt_->event_text();
}

void Supervisor::disconnect()
{
	terminate(EXIT_OK, "disconnect", ctrl::Code::normal);
}

} // namespace vpn::client
