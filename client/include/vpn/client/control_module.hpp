/**
 * @file control_module.hpp
 * @brief The client's session control: liveness, rekey and the UDP switch
 *        (SRD/docs/03-client-architecture.md §3, SRD/docs/02-protocol.md §7–§8).
 *
 * It does no I/O and reads no clock: the session passes the time in, and the module acts through
 * IControlOutput. A 1 s tick() drives every timeout.
 */
#ifndef VPN_CLIENT_CONTROL_MODULE_HPP
#define VPN_CLIENT_CONTROL_MODULE_HPP

#include "vpn/client/net_messages.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/keys.hpp"

#include <cstdint>
#include <string_view>

namespace vpn::client
{

/** What ControlModule asks the session to do. */
class IControlOutput
{
public:
	IControlOutput() = default;
	virtual ~IControlOutput() = default;
	IControlOutput(const IControlOutput&) = delete;
	IControlOutput& operator=(const IControlOutput&) = delete;

	/** @brief Sends a message over TCP. @return Err::ok, or an error: the connection is lost. */
	virtual Err send_tcp(const ctrl::Message& message) = 0;

	/** @brief Sends a message over UDP under the current send key. @return Err::ok, or an error,
	 *         which counts as a lost probe. */
	virtual Err send_udp(const ctrl::Message& message) = 0;

	/**
	 * @brief Sends IP packets over this transport from now on.
	 * @param transport The transport.
	 * @param reason Why, for the user: "udp_enabled", "udp_disabled" or "fallback <CODE>".
	 */
	virtual void use_transport(DataTransport transport, std::string_view reason) = 0;

	/** @brief Renews the TLS keys. @return Err::ok, or an error: the connection is lost. */
	virtual Err update_tls_keys() = 0;

	/**
	 * @brief A UDP switch ended.
	 * @param udp_wanted What was asked for.
	 * @param applied Whether the transport is now what was asked for.
	 * @param reason Why not, for the user.
	 */
	virtual void switch_done(bool udp_wanted, bool applied, std::string_view reason) = 0;

	/** @brief The connection is lost. The module must not be used after this. */
	virtual void lost(std::string_view reason) = 0;
};

/** One session's control logic. Runs on the network thread. */
class ControlModule
{
public:
	/**
	 * @param keys The session's UDP keys, installed already. Must outlive the module.
	 * @param out Where actions go. Must outlive the module.
	 * @param timings Timeouts.
	 * @param rekey_interval_s `tunnel.rekey_interval_s`.
	 * @param now_ms Current time: the session counts as alive on TCP from here.
	 */
	ControlModule(SessionKeys& keys, IControlOutput& out, const NetTimings& timings,
	              std::uint32_t rekey_interval_s, std::uint64_t now_ms);

	ControlModule(const ControlModule&) = delete;
	ControlModule& operator=(const ControlModule&) = delete;

	/**
	 * @brief Records a valid packet or frame on a channel.
	 * @param channel Where it came from.
	 * @param now_ms Current time.
	 */
	void on_valid(ctrl::Channel channel, std::uint64_t now_ms) noexcept;

	/**
	 * @brief Handles a message from the server. The caller has checked the channel rules and
	 *        recorded the packet with on_valid().
	 * @param message The message.
	 * @param now_ms Current time.
	 */
	void on_message(const ctrl::Message& message, std::uint64_t now_ms);

	/**
	 * @brief Turns UDP on or off (`tunnel.udp_enabled`). Ends with switch_done(), maybe at once.
	 * @param on The new value.
	 * @param now_ms Current time.
	 * @return Err::ok, or Err::busy while a switch or a rekey runs.
	 */
	Err set_udp(bool on, std::uint64_t now_ms);

	/** @param seconds New `tunnel.rekey_interval_s`. */
	void set_rekey_interval(std::uint32_t seconds) noexcept;

	/**
	 * @brief Checks every timeout. Call about once a second.
	 * @param now_ms Current time.
	 */
	void tick(std::uint64_t now_ms);

	/** @return Where IP packets go now. */
	[[nodiscard]] DataTransport transport() const noexcept;

	/** @return Whether a UDP switch runs. */
	[[nodiscard]] bool switching() const noexcept;

	/** @return Whether a rekey waits for REKEY_ACK or for the first packet under the new key. */
	[[nodiscard]] bool rekeying() const noexcept;

private:
	enum class Switch
	{
		none,
		registering, /**< UDP_REGISTER sent. */
		probing      /**< UDP_PROBE sent. */
	};

	enum class Rekey
	{
		idle,
		waiting_ack, /**< REKEY sent. */
		confirming   /**< New keys in use, nothing received under them yet. */
	};

	std::uint32_t next_request_id() noexcept;
	bool send_tcp(const ctrl::Message& message);
	void send_probe(std::uint64_t now_ms);
	void fail_switch(ctrl::Code code, std::string_view reason);
	void fall_back(ctrl::Code code);
	void start_rekey(std::uint64_t now_ms);
	void on_rekey_ack(std::uint32_t request_id, const ctrl::RekeyAck& ack, std::uint64_t now_ms);
	void on_error(std::uint32_t request_id, const ctrl::Error& error, std::uint64_t now_ms);
	void lose(std::string_view reason);
	void check_liveness(std::uint64_t now_ms);
	void check_switch(std::uint64_t now_ms);
	void check_rekey(std::uint64_t now_ms);

	SessionKeys& keys_;
	IControlOutput& out_;
	NetTimings timings_;
	std::uint64_t rekey_interval_ms_;
	bool lost_ = false;
	std::uint32_t request_id_ = 0;

	DataTransport transport_ = DataTransport::tcp;
	std::uint64_t last_tcp_ms_;
	std::uint64_t last_udp_ms_ = 0;
	std::uint64_t last_heartbeat_ms_;
	std::uint64_t last_probe_ms_ = 0;

	Switch switch_ = Switch::none;
	std::uint32_t switch_request_ = 0;
	std::uint64_t switch_started_ms_ = 0;
	std::uint64_t probe_nonce_ = 0;
	std::uint64_t probe_sent_ms_ = 0;

	Rekey rekey_ = Rekey::idle;
	std::uint32_t rekey_request_ = 0;
	std::uint8_t rekey_key_id_ = 0;
	std::uint64_t rekey_started_ms_ = 0;
	std::uint64_t last_rekey_ms_;
	std::uint64_t rekey_retry_ms_ = 0; /**< No rekey before this time, after REKEY_FAILED. */
	crypto::SecretKey rekey_secret_;   /**< Our X25519 key for the rekey in progress. */
};

} // namespace vpn::client

#endif // VPN_CLIENT_CONTROL_MODULE_HPP
