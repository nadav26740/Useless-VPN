/**
 * @file server_session.hpp
 * @brief One client's TCP connection on a worker: TLS handshake, login, TUN_CONFIG or WELCOME,
 *        frames, end
 *        (SRD/docs/09-server-architecture.md §3, §6).
 */
#ifndef VPN_SERVER_SERVER_SESSION_HPP
#define VPN_SERVER_SERVER_SESSION_HPP

#include "vpn/control_msg.hpp"
#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/framing.hpp"
#include "vpn/hello.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/server/client_receiver.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/server/session_control.hpp"
#include "vpn/server/session_registry.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace vpn::server
{

/** A worker's copy of the authorized keys: key → client name. */
using AuthorizedKeys = std::map<crypto::PublicKey, std::string>;

/** What TUN_CONFIG and WELCOME tell every client, besides its own address. */
struct SessionNetwork
{
	TunConfig::Ip4 subnet{};
	std::uint16_t mtu = proto::DEFAULT_MTU;
	std::optional<std::array<std::uint8_t, 16>> subnet6; /**< Set when IPv6 is on. */
	std::vector<TunConfig::Ip4> dns;
};

/** What a worker tells main about its sessions. Each may be empty. */
struct SessionEvents
{
	std::function<void(const std::string& name, const TunConfig::Ip4& ip)> up;
	/** A session that was open has ended. counters are its final totals. */
	std::function<void(const std::string& name, ctrl::Code reason, const SessionCounters& counters)>
	    down;
	/** The same key logged in here: the worker that owns its old session must end it. */
	std::function<void(const SessionPlace& old_place)> replaced_elsewhere;
};

/** Everything a worker's sessions share. All references must outlive the sessions. */
struct WorkerContext
{
	std::uint8_t worker;
	loop::EventLoop& loop;
	Logger& logger;
	const TlsContext& tls;
	SessionRegistry& registry;
	SessionTable& table;
	ServerSender& sender;
	ClientReceiver& receiver;
	SessionControl& control;
	SessionNetwork network;
	AuthorizedKeys authorized;
	SessionEvents events;
	std::uint64_t blackhole_ms = 0; /**< Test mode --blackhole: silence after login. */
};

/** How a session ends. */
enum class Ending
{
	quiet, /**< Send nothing: the connection broke, or the client closed. */
	close, /**< Send `CLOSE <code>`. */
	error  /**< Send `ERROR <code>` with request_id 0, then `CLOSE <code>`. */
};

class SessionSet;

/** One client connection. Runs on its worker's thread. */
class ServerSession
{
public:
	enum class State
	{
		handshake,
		hello_wait, /**< Version 3: the key is authorized, HELLO hasn't come yet. */
		open,
		ended
	};

	/** How long an ended session's connection may take to send its last bytes. */
	static constexpr std::uint64_t LINGER_MS = 2000;

	/**
	 * @param set The worker's sessions, which own this one.
	 * @param ticket Counts this connection as a handshake in progress until login.
	 * @param tcp The accepted connection.
	 * @param now_ms The worker loop's time.
	 */
	ServerSession(SessionSet& set, SessionRegistry::HandshakeTicket ticket,
	              loop::HandlePtr<uv_tcp_t> tcp, std::uint64_t now_ms);
	~ServerSession();

	ServerSession(const ServerSession&) = delete;
	ServerSession& operator=(const ServerSession&) = delete;

	/**
	 * @brief Starts reading. The handshake and HELLO have HANDSHAKE_TIMEOUT, which the Sweeper
	 *        enforces.
	 * @return Err::ok, Err::crypto when TLS can't start, or Err::io when libuv fails. Then the
	 *         session has ended.
	 */
	Err start();

	/**
	 * @brief Ends the session: sends what `how` says, releases its slot, and closes the connection
	 *        once the last bytes are out. The SessionSet destroys it later. Ending twice does nothing.
	 * @param how What to tell the client.
	 * @param code The code for ERROR and CLOSE, and for the log.
	 * @param text Text of the ERROR.
	 */
	void end(Ending how, ctrl::Code code, std::string_view text = {}) noexcept;

	/** @return Where the session is in its life. */
	[[nodiscard]] State state() const noexcept;

	/** @return The data the data path uses. */
	[[nodiscard]] DataSession& data() noexcept;

	/** @return Its slot and generation after login. */
	[[nodiscard]] const std::optional<SessionPlace>& place() const noexcept;

	/** @return The client's key after login. */
	[[nodiscard]] const std::optional<crypto::PublicKey>& key() const noexcept;

	/** @return The client's name after login. */
	[[nodiscard]] const std::string& name() const noexcept;

	/** @return When the login finished, for the admin socket. Epoch before that. */
	[[nodiscard]] std::chrono::system_clock::time_point since() const noexcept;

	/** @return The client's protocol version and what it says it is, after login. */
	[[nodiscard]] const PeerInfo& peer() const noexcept;

	/** @return When the connection was accepted. */
	[[nodiscard]] std::uint64_t started_ms() const noexcept;

private:
	void on_read(ssize_t size) noexcept;
	void continue_handshake() noexcept;
	void login() noexcept;
	bool authorize() noexcept;
	void on_first_message(const ctrl::Message& message);
	void on_hello(const Hello& hello);
	void open_session(std::optional<Welcome> welcome) noexcept;
	[[nodiscard]] bool takes_frames() const noexcept;
	void read_frames() noexcept;
	void on_frame(const Frame& frame) noexcept;
	[[nodiscard]] std::uint64_t now() const noexcept;

	SessionSet& set_;
	WorkerContext& context_;
	SessionRegistry::HandshakeTicket ticket_;
	DataSession data_;
	TcpFramer framer_;
	State state_ = State::handshake;
	std::optional<SessionPlace> place_;
	std::optional<crypto::PublicKey> key_;
	std::string name_;
	PeerInfo peer_;
	std::uint64_t started_ms_;
	std::chrono::system_clock::time_point since_{};
	std::array<char, 16384> received_{};
	std::array<std::uint8_t, 16384> plain_{};
};

/**
 * One worker's sessions. Runs on that worker's thread.
 *
 * An ended session's connection stays open until its last bytes are out, at most
 * ServerSession::LINGER_MS. To stop a worker: stop its other handles, end the sessions, then run
 * the loop until it has nothing left before destroying it.
 */
class SessionSet
{
public:
	/** @param context What the sessions share. Must outlive the set. */
	explicit SessionSet(WorkerContext& context);

	/** @brief Ends every live session without a word and closes the connections. */
	~SessionSet();

	SessionSet(const SessionSet&) = delete;
	SessionSet& operator=(const SessionSet&) = delete;

	/** @return What the sessions share. */
	[[nodiscard]] WorkerContext& context() noexcept;

	/**
	 * @brief Takes a new session and starts it.
	 * @param session The session.
	 * @return Err::ok, or the error of ServerSession::start(). Then the session has ended.
	 */
	Err add(std::unique_ptr<ServerSession> session);

	/**
	 * @brief Calls a function for every session that hasn't ended. It may end sessions.
	 * @param visit The function.
	 */
	void for_each(const std::function<void(ServerSession&)>& visit);

	/**
	 * @brief Ends the session at a place, for KICK or when its key logged in again.
	 * @param place Slot and generation.
	 * @param how What to tell the client.
	 * @param code Code for ERROR and CLOSE.
	 * @return Whether such a session was here.
	 */
	bool end_at(const SessionPlace& place, Ending how, ctrl::Code code);

	/**
	 * @brief Replaces the authorized keys (SET_AUTHORIZED). Sessions whose key is gone get
	 *        `ERROR REVOKED` + `CLOSE`.
	 * @param keys The new keys.
	 */
	void set_authorized(AuthorizedKeys keys);

	/** @brief Ends every session with `CLOSE <code>`, for STOP. */
	void end_all(ctrl::Code code);

	/** @return Sessions that haven't ended. */
	[[nodiscard]] std::size_t size() const noexcept;

	/** @brief Destroys the ended sessions after the current callback. Sessions call it. */
	void reap_later() noexcept;

	/** @brief Destroys the ended sessions now. Never call it from a session's own callback. */
	void reap() noexcept;

private:
	WorkerContext& context_;
	std::list<std::unique_ptr<ServerSession>> sessions_;
	loop::HandlePtr<uv_check_t> reaper_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_SESSION_HPP
