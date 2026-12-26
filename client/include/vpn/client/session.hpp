/**
 * @file session.hpp
 * @brief One connection to the server, from TCP connect to its end
 *        (SRD/docs/03-client-architecture.md §3, SRD/docs/02-protocol.md §4).
 *
 * The first phases are the SessionEstablisher's state machine:
 * TCP_CONNECT → TLS → TUNCFG_WAIT → TRANSPORT_SELECT → RUNNING. Every wait has a timeout. A session
 * that ended reports it once through ISessionEvents and then only waits to be destroyed. Destroy it
 * outside its own callbacks: from a bridge command, for example.
 */
#ifndef VPN_CLIENT_SESSION_HPP
#define VPN_CLIENT_SESSION_HPP

#include "vpn/buffer.hpp"
#include "vpn/client/control_module.hpp"
#include "vpn/client/incoming.hpp"
#include "vpn/client/net_messages.hpp"
#include "vpn/client/outgoing.hpp"
#include "vpn/client/sender.hpp"
#include "vpn/client/transport.hpp"
#include "vpn/crypto.hpp"
#include "vpn/hello.hpp"
#include "vpn/keys.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/packet.hpp"
#include "vpn/tls_session.hpp"
#include "vpn/tun_config.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string_view>

namespace vpn::client
{

/** What a session tells its owner. Each of the last three ends the session. */
class ISessionEvents
{
public:
	ISessionEvents() = default;
	virtual ~ISessionEvents() = default;
	ISessionEvents(const ISessionEvents&) = delete;
	ISessionEvents& operator=(const ISessionEvents&) = delete;

	/** @brief TUN_CONFIG or WELCOME arrived and the transport is chosen. */
	virtual void established(const TunConfig& config, DataTransport transport,
	                         const PeerInfo& server) = 0;

	/** @brief A `tunnel.udp_enabled` change ended. */
	virtual void setting_result(bool applied, std::string_view reason) = 0;

	/** @brief A running session moved its IP packets to another transport. */
	virtual void transport_changed(DataTransport transport, std::string_view reason) = 0;

	/** @brief The server's key isn't known. The connection is closed. */
	virtual void fingerprint(const TunConfig::Ip4& server_ip, const crypto::PublicKey& key) = 0;

	/** @brief The connection is lost: reconnect. */
	virtual void lost(std::string_view reason) = 0;

	/** @brief The client must terminate. */
	virtual void fatal(std::string_view reason) = 0;
};

/** One connection. Runs on the network thread. */
class Session final : private IControlOutput, private IIncomingSink
{
public:
	enum class Phase
	{
		tcp_connect,
		tls,
		tun_config_wait, /**< For TUN_CONFIG in version 2, WELCOME in version 3. */
		transport_select,
		running,
		ended
	};

	/** All references must outlive the session. */
	Session(loop::EventLoop& loop, BufferPool& pool, Logger& logger, const NetTimings& timings,
	        ISessionEvents& events);
	~Session() override;

	Session(const Session&) = delete;
	Session& operator=(const Session&) = delete;

	/**
	 * @brief Starts connecting.
	 * @param settings Server, ports, UDP and rekey settings.
	 * @param seed The client's key.
	 * @param host_key The known_hosts entry for the server, if any.
	 * @return Err::ok; Err::crypto when TLS can't be set up with the key (fatal); Err::io when the
	 *         connection can't start (reconnect). After a failure the session has ended, without
	 *         an event.
	 */
	Err start(const Settings& settings, const crypto::SecretKey& seed,
	          const std::optional<crypto::PublicKey>& host_key);

	/**
	 * @brief Starts forwarding IP packets.
	 * @param tun_fd tun0, lent by main until the session is destroyed.
	 * @param tun_offload tun0 has offloads (vpn/offload.hpp).
	 * @return Err::ok; Err::invalid when the session isn't running; Err::io when libuv fails;
	 *         Err::no_memory without the 64 KB offload buffers.
	 */
	Err start_data(int tun_fd, bool tun_offload);

	/**
	 * @brief Changes `tunnel.udp_enabled`. setting_result() follows, maybe at once.
	 * @param on The new value.
	 * @return Err::ok; Err::busy while a switch or rekey runs; Err::invalid when not running.
	 */
	Err set_udp(bool on);

	/** @param seconds New `tunnel.rekey_interval_s`. */
	void set_rekey_interval(std::uint32_t seconds) noexcept;

	/** @param on New `tunnel.udp_silent_drop`: false logs every bad datagram at debug level. */
	void set_silent_drop(bool on) noexcept;

	/**
	 * @brief Ends the session without an event.
	 * @param send_close Whether to send `CLOSE <reason>` first.
	 * @param reason The close code.
	 */
	void stop(bool send_close, ctrl::Code reason) noexcept;

	/** @return Where the session is. */
	[[nodiscard]] Phase phase() const noexcept;

	/** @return The transport of IP packets. */
	[[nodiscard]] DataTransport transport() const noexcept;

	/** @return This session's packets so far. */
	[[nodiscard]] PacketCounters counters() const noexcept;

private:
	// IControlOutput
	Err send_tcp(const ctrl::Message& message) override;
	Err send_udp(const ctrl::Message& message) override;
	void use_transport(DataTransport transport, std::string_view reason) override;
	Err update_tls_keys() override;
	void switch_done(bool udp_wanted, bool applied, std::string_view reason) override;
	void lost(std::string_view reason) override;

	// IIncomingSink
	void on_valid(ctrl::Channel channel) override;
	void on_packet(std::span<const std::uint8_t> packet) override;
	void on_control(const ctrl::Message& message, ctrl::Channel channel) override;
	void on_protocol_error(std::string_view reason) override;
	void on_tls_end(std::string_view reason) override;

	void on_connected(Err result) noexcept;
	void on_tcp_bytes(std::span<const std::uint8_t> bytes) noexcept;
	void continue_handshake() noexcept;
	void start_login() noexcept;
	void on_tun_config_wait(const ctrl::Message& message);
	bool on_welcome(const ctrl::Message& message);
	[[nodiscard]] const char* login_reply() const noexcept;
	void accept_tun_config(const TunConfig& config);
	Err open_udp();
	/** @brief Turns on what `tunnel.ack_spacing` asks for. Without a timer it stays off. */
	void space_acks() noexcept;
	void on_phase_timeout() noexcept;
	void flush() noexcept;
	/** @brief With offloads, writes the packets joined for tun0. A write error is fatal. */
	void flush_tun() noexcept;
	void end(bool send_close, ctrl::Code reason) noexcept;
	void lose(std::string_view reason) noexcept;
	void fail(std::string_view reason) noexcept;

	/** @brief Ends with a fatal error that names the known and the offered host key. */
	void fail_changed_key() noexcept;
	[[nodiscard]] std::uint64_t now() const noexcept;

	loop::EventLoop& loop_;
	BufferPool& pool_;
	Logger& logger_;
	NetTimings timings_;
	ISessionEvents& events_;
	Settings settings_;
	std::optional<crypto::PublicKey> known_key_; /**< The known_hosts entry of the server. */
	Phase phase_ = Phase::tcp_connect;
	TcpTransport tcp_;
	UdpTransport udp_;
	OutgoingModule outgoing_;
	std::unique_ptr<TlsContext> tls_context_;
	std::unique_ptr<TlsSession> tls_;
	SessionKeys keys_{ Role::client };
	PacketCodec codec_{ keys_ };
	std::unique_ptr<Sender> sender_;
	std::unique_ptr<IncomingModule> incoming_;
	std::unique_ptr<ControlModule> control_;
	TunConfig config_;
	PeerInfo server_;
	Hello hello_; // what was offered, to check WELCOME
	loop::Timer phase_timer_;
	loop::Timer ticker_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_SESSION_HPP
