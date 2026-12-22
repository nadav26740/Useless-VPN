/**
 * @file control_server.hpp
 * @brief The client's control socket (SRD/docs/04-config-and-control.md §4): parses commands, asks
 *        ControlActions to do them, formats replies and events. Runs on the main thread.
 */
#ifndef VPN_CLIENT_CONTROL_SERVER_HPP
#define VPN_CLIENT_CONTROL_SERVER_HPP

#include "vpn/client/net_messages.hpp"
#include "vpn/error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/line_server.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/tun_config.hpp"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace vpn::client
{

/** The client's states (SRD/client/uml/5-state.mermaid). */
enum class ClientState : std::uint8_t
{
	startup,
	connecting,
	network_setup,
	running,
	reconnecting,
	terminating
};

/** @return The name in `status` and `EVENT state`, e.g. "RUNNING". */
const char* to_string(ClientState state) noexcept;

/** The fields of `status`. */
struct ClientStatus
{
	ClientState state = ClientState::startup;
	std::optional<DataTransport> transport; /**< None while not running. */
	std::optional<TunConfig> tun;           /**< None while tun0 has no address. */
	TunConfig::Ip4 server{};
	PacketCounters counters;
	std::uint64_t reconnects = 0;
	std::optional<std::chrono::system_clock::time_point> since; /**< Entered RUNNING; none if not. */
	std::optional<PeerInfo> peer; /**< The server of this session. None while not running. */
};

/** The reply to `set`. */
struct SetReply
{
	enum class Kind : std::uint8_t
	{
		ok,
		rejected,      /**< The server refused it. */
		busy,          /**< A UDP switch is already running. */
		not_connected, /**< tunnel.udp_enabled while not RUNNING. */
		invalid        /**< Local validation failed. */
	};

	Kind kind = Kind::ok;
	std::string reason; /**< For rejected and invalid. */
};

/** What the control commands do. The client implements it; tests use a fake. */
class ControlActions
{
public:
	using StatusDone = std::function<void(const ClientStatus&)>;
	using SetDone = std::function<void(const SetReply&)>;

	ControlActions() = default;
	virtual ~ControlActions() = default;
	ControlActions(const ControlActions&) = delete;
	ControlActions& operator=(const ControlActions&) = delete;

	/** @brief Collects the status, now or later. @param done Called once, unless the client stops. */
	virtual void query_status(StatusDone done) = 0;

	/**
	 * @brief Reads a setting.
	 * @param key `section.key`.
	 * @param value Receives the value.
	 * @return Err::ok, or Err::invalid for an unknown key.
	 */
	virtual Err get(std::string_view key, std::string& value) = 0;

	/**
	 * @brief Changes a setting. tunnel.udp_enabled replies after the UDP switch ends.
	 * @param key `section.key`.
	 * @param value New value.
	 * @param done Called once, now or later, unless the client stops.
	 */
	virtual void set(std::string_view key, std::string_view value, SetDone done) = 0;

	/**
	 * @brief Answers the pending fingerprint question.
	 * @param accept Whether the user trusts the key.
	 * @return Err::ok, or Err::again when no question is pending.
	 */
	virtual Err fingerprint(bool accept) = 0;

	/** @return The pending fingerprint question's event text, for a client that just subscribed. */
	[[nodiscard]] virtual std::optional<std::string> pending_event() const = 0;

	/** @brief Starts the termination (exit 0). The reply OK has already been queued. */
	virtual void disconnect() = 0;
};

/** The command table on a LineServer. */
class ControlServer
{
public:
	static constexpr mode_t SOCKET_MODE = 0600;
	static constexpr mode_t GROUP_SOCKET_MODE = 0660; /**< With paths.control_socket_group. */

	/**
	 * @brief Creates the server without a socket. Throws std::runtime_error when libuv fails.
	 * @param loop The main loop.
	 * @param actions What the commands do. Must outlive the server.
	 * @param logger Where control actions are logged. Must outlive the server.
	 */
	ControlServer(loop::EventLoop& loop, ControlActions& actions, Logger& logger);

	~ControlServer();
	ControlServer(const ControlServer&) = delete;
	ControlServer& operator=(const ControlServer&) = delete;

	/**
	 * @brief Creates the socket file and starts serving. Without a group the file is root-only
	 *        (0600); with one it is 0660 and belongs to that group, so its members can use vpnctl.
	 * @param path The socket path. Its folder is made if missing.
	 * @param group paths.control_socket_group: a group name, or empty.
	 * @param error Receives a readable message on failure.
	 * @return As LineServer::bind() and listen(); Err::invalid when the group doesn't exist;
	 *         Err::io when the socket can't be given to it.
	 */
	Err open(const std::string& path, const std::string& group, std::string& error);

	/**
	 * @brief Sends `EVENT <text>` to every subscribed client.
	 * @param text E.g. "state RUNNING".
	 */
	void broadcast(std::string_view text);

	/**
	 * @brief Formats a `status` reply.
	 * @param status The fields.
	 * @return The text after "OK ".
	 */
	[[nodiscard]] static std::string status_text(const ClientStatus& status);

private:
	using Run = void (ControlServer::*)(loop::LineServer::ClientId, loop::LineServer::Args);

	/** @brief Wraps a command: checks its number of fields and catches what it throws. */
	loop::LineServer::Handler command(std::size_t fields, Run run);

	void status(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void get(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void set(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void fingerprint(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void subscribe(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void disconnect(loop::LineServer::ClientId client, loop::LineServer::Args args);
	void quit(loop::LineServer::ClientId client, loop::LineServer::Args args);

	ControlActions& actions_;
	Logger& logger_;
	std::shared_ptr<bool> alive_; // late replies check it: the server may be gone
	std::unique_ptr<loop::LineServer> server_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_CONTROL_SERVER_HPP
