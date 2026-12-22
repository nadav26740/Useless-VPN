/**
 * @file supervisor.hpp
 * @brief The client's main thread (SRD/docs/03-client-architecture.md §1, §4): startup, the state
 *        machine (SRD/client/uml/5-state.mermaid), the control socket, reconnects and termination.
 */
#ifndef VPN_CLIENT_SUPERVISOR_HPP
#define VPN_CLIENT_SUPERVISOR_HPP

#include "vpn/client/backoff.hpp"
#include "vpn/client/control_server.hpp"
#include "vpn/client/dns.hpp"
#include "vpn/client/killswitch.hpp"
#include "vpn/client/known_hosts.hpp"
#include "vpn/client/net_messages.hpp"
#include "vpn/client/network_setup.hpp"
#include "vpn/client/prompt.hpp"
#include "vpn/client/route.hpp"
#include "vpn/client/settings.hpp"
#include "vpn/error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/os/state_file.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>

namespace vpn::client
{

/** The command line of `vpn-client` (SRD/docs/04-config-and-control.md §6). */
struct ClientOptions
{
	std::string config_path = "/etc/vpnclient/client.conf";
	bool verbose = false; /**< `-v`: log at debug, whatever the config says. */
};

/** Exit codes of `vpn-client`. */
inline constexpr int EXIT_OK = 0;
inline constexpr int EXIT_FAILED = 1;

/** What NetworkSetup changes the system with. */
struct ClientSystem
{
	std::unique_ptr<ITunDevice> tun;
	std::unique_ptr<IRouteManager> routes;
	std::unique_ptr<IDnsManager> dns;
	std::unique_ptr<IKillSwitch> kill_switch;
};

/**
 * @brief The real system: tun0, rtnetlink, resolv.conf (its backup next to the state file) and
 *        nftables.
 * @param settings The loaded settings.
 * @param resolv_conf Normally /etc/resolv.conf.
 * @return The objects.
 */
ClientSystem linux_system(const Settings& settings, const std::string& resolv_conf);

/** Where the client meets the system. Tests replace it. */
struct ClientPlatform
{
	std::function<ClientSystem(const Settings& settings, const std::string& resolv_conf)> system =
	    linux_system;
	std::string resolv_conf = "/etc/resolv.conf";
	bool check_privileges = true; /**< SRD/docs/05-os-integration.md §7. */
	NetTimings timings;           /**< The network thread's timeouts. */
};

/** Runs the client on the calling thread, which becomes the main thread. */
class Supervisor final : private ControlActions
{
public:
	static constexpr std::uint64_t STOP_TIMEOUT_MS = 3000;

	/**
	 * @param options The command line.
	 * @param platform The system. Must outlive the supervisor.
	 * @param logger The logger. Its level and file follow the config.
	 */
	Supervisor(ClientOptions options, const ClientPlatform& platform, FileLogger& logger);

	~Supervisor() override;
	Supervisor(const Supervisor&) = delete;
	Supervisor& operator=(const Supervisor&) = delete;

	/**
	 * @brief Starts, connects and reconnects until SIGINT, SIGTERM, `disconnect` or a fatal error,
	 *        then terminates. Call it once.
	 * @return EXIT_OK for a signal or `disconnect`, EXIT_FAILED after a startup failure or a fatal
	 *         error.
	 */
	int run() noexcept;

private:
	enum class Waiting : std::uint8_t
	{
		nothing,
		reconnect, // STOPPED, then the backoff timer
		termination
	};

	struct PendingSet
	{
		std::string key;
		std::string value;
		SetDone done;
	};

	Err start(std::string& error);
	Err watch_signals(std::string& error);
	loop::HandlePtr<uv_timer_t> make_timer();
	Err start_network(std::string& error);
	void connect();
	void on_event(net::Event event);
	void on_fingerprint(const net::FingerprintRequest& request);
	void on_answer(const TunConfig::Ip4& server, const crypto::PublicKey& key, bool accepted);
	void on_established(const net::SessionEstablished& established);
	void on_setting_result(const net::SettingResult& result);
	void on_transport(const net::TransportChanged& changed);
	void on_stats(const net::Stats& stats);
	void on_lost(std::string_view reason);
	void on_stopped();
	void set_state(ClientState state);
	void broadcast(std::string_view text);
	void send(net::Command command);
	void guarded(const std::function<void()>& action) noexcept;
	void terminate(int exit_code, std::string_view reason, ctrl::Code code) noexcept;
	void finish(bool timed_out) noexcept;
	void close_network() noexcept;
	void answer_status_queries();
	Err apply_locally(const SettingDescriptor& setting, std::string& error);
	[[nodiscard]] ClientStatus status() const;

	// ControlActions
	void query_status(StatusDone done) override;
	Err get(std::string_view key, std::string& value) override;
	void set(std::string_view key, std::string_view value, SetDone done) override;
	Err fingerprint(bool accept) override;
	[[nodiscard]] std::optional<std::string> pending_event() const override;
	void disconnect() override;

	ClientOptions options_;
	const ClientPlatform& platform_;
	FileLogger& logger_;
	ClientState state_ = ClientState::startup;
	Waiting waiting_ = Waiting::nothing;
	int exit_code_ = EXIT_OK;
	std::string reason_;      // why the client terminates
	std::string lost_reason_; // why the last session ended
	bool timed_out_ = false;
	loop::EventLoop loop_;

	FileConfigStore config_;
	SettingsManager settings_{ config_ };
	std::unique_ptr<KnownHostsStore> known_hosts_;
	ClientSystem system_;
	std::unique_ptr<os::StateFile> state_file_;
	std::unique_ptr<NetworkSetup> network_;
	BackoffPolicy backoff_;
	std::unique_ptr<ControlServer> control_;
	std::unique_ptr<ControlSocketPrompt> socket_prompt_;
	std::unique_ptr<TtyPrompt> tty_prompt_;
	IFingerprintPrompt* prompt_ = nullptr;

	NetBridge bridge_;
	std::thread net_thread_;
	bool net_running_ = false;
	loop::HandlePtr<uv_signal_t> sigint_;
	loop::HandlePtr<uv_signal_t> sigterm_;
	loop::HandlePtr<uv_timer_t> backoff_timer_;
	loop::HandlePtr<uv_timer_t> stop_timer_;

	std::optional<DataTransport> transport_;
	std::optional<TunConfig> tun_;
	std::optional<PeerInfo> peer_; // the server of the last session
	PacketCounters counters_; // the last STATS
	std::uint64_t reconnects_ = 0;
	std::chrono::system_clock::time_point running_since_; // the last entry into RUNNING
	std::uint64_t next_query_ = 1;
	std::map<std::uint64_t, StatusDone> status_queries_;
	std::optional<PendingSet> pending_set_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_SUPERVISOR_HPP
