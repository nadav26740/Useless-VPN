/**
 * @file session_control.hpp
 * @brief The server's answers to control messages (SRD/docs/09-server-architecture.md §6,
 *        SRD/docs/02-protocol.md §6–§8).
 */
#ifndef VPN_SERVER_SESSION_CONTROL_HPP
#define VPN_SERVER_SESSION_CONTROL_HPP

#include "vpn/buffer.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/server_sender.hpp"

namespace vpn::server
{

/** What the session does after a control message. */
enum class ControlResult
{
	keep,           /**< Go on. */
	close,          /**< The client ended the session: close without a reply. */
	protocol_error, /**< Send `ERROR PROTOCOL_ERROR` + `CLOSE`, then close. */
	failed          /**< The reply couldn't be sent: close. */
};

/** Answers control messages for one worker's sessions. Runs on that worker's thread. */
class SessionControl
{
public:
	/**
	 * @param sender The worker's sender. Must outlive this object.
	 * @param pool The worker's buffers, for UDP replies. Must outlive this object.
	 * @param udp_available false in test mode `--no-udp`: UDP_REGISTER is refused.
	 */
	SessionControl(ServerSender& sender, BufferPool& pool, bool udp_available);

	SessionControl(const SessionControl&) = delete;
	SessionControl& operator=(const SessionControl&) = delete;

	/**
	 * @brief Handles a message that came over TCP. Replies are queued on the sender.
	 * @param session The session it came from.
	 * @param message The decoded message.
	 * @return What the session does next. A message the server never receives, or one that
	 *         doesn't belong on TCP, is a protocol error. An unknown request of version 3 gets
	 *         `ERROR UNSUPPORTED`, and another unknown message is ignored.
	 */
	ControlResult on_tcp(DataSession& session, const ctrl::Message& message);

	/**
	 * @brief Handles a message that came over UDP: UDP_PROBE gets UDP_PROBE_PONG. The receiver has
	 *        checked that the session takes UDP. Anything else is dropped.
	 * @param session The session it came from.
	 * @param message The decoded message.
	 */
	void on_udp(DataSession& session, const ctrl::Message& message);

	/**
	 * @brief Test mode `--drop-heartbeats`: ignore the first HEARTBEATs of every session.
	 * @param count How many to ignore per session.
	 */
	void set_drop_heartbeats(std::uint32_t count) noexcept;

	/** @return UDP_PROBE_PONGs that couldn't be sent. */
	[[nodiscard]] std::uint64_t dropped_pongs() const noexcept;

private:
	ControlResult reply(DataSession& session, const ctrl::Message& message);
	ControlResult rekey(DataSession& session, std::uint32_t request_id, const ctrl::Rekey& rekey);

	ServerSender& sender_;
	BufferPool& pool_;
	bool udp_available_;
	std::uint32_t drop_heartbeats_ = 0;
	std::uint64_t dropped_pongs_ = 0;
};

} // namespace vpn::server

#endif // VPN_SERVER_SESSION_CONTROL_HPP
