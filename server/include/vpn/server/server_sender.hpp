/**
 * @file server_sender.hpp
 * @brief Everything a worker sends to its clients (SRD/docs/09-server-architecture.md §5).
 *
 * Packets are collected during one burst and sent by flush(): UDP with one sendmmsg, TCP with one
 * uv_write per session. Call flush() before the callback that sent them returns.
 *
 * TCP data frames in a row for the same session are gathered into one TLS record of up to
 * TlsSession::MAX_RECORD bytes, so a burst of small packets costs a few SSL_write calls instead of
 * one each. The record goes to TLS before anything else is written for that session.
 *
 * With pace_udp() the packets for a client over UDP wait in a UdpPacer, and flush() or a timer sends
 * those whose time has come. They are sealed only then, so packet numbers leave in order.
 */
#ifndef VPN_SERVER_SERVER_SENDER_HPP
#define VPN_SERVER_SERVER_SENDER_HPP

#include "vpn/buffer.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/error.hpp"
#include "vpn/log.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/protocol.hpp"
#include "vpn/os/udp_io.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/udp_pacer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <netinet/in.h>
#include <sys/socket.h>
#include <vector>

namespace vpn::server
{

/** Sends for one worker. Not thread-safe. */
class ServerSender
{
public:
	/**
	 * @brief Creates a sender.
	 * @param sessions The worker's sessions. Must outlive the sender.
	 * @param udp_fd The worker's UDP socket, non-blocking. The sender doesn't own it.
	 */
	ServerSender(const SessionTable& sessions, int udp_fd);

	ServerSender(const ServerSender&) = delete;
	ServerSender& operator=(const ServerSender&) = delete;

	/**
	 * @brief Logs every control message sent, at debug (SRD/docs/07-test-server.md §3).
	 * @param logger The worker's logger, or nullptr for none. Must outlive the sender.
	 */
	void set_logger(Logger* logger) noexcept;

	/**
	 * @brief Joins the datagrams for one client into UDP GSO messages (vpn/os/udp_io.hpp).
	 * @param on Only when os::udp_gso_supported() says the kernel has it.
	 */
	void set_udp_gso(bool on) noexcept;

	/** @return Whether UDP GSO is on: asked for, and the kernel never refused it. */
	[[nodiscard]] bool udp_gso() const noexcept;

	/**
	 * @brief Limits how fast each client gets packets over UDP. Control messages and TCP aren't
	 *        limited. Throws std::bad_alloc, or std::runtime_error when libuv fails.
	 * @param loop The worker's loop. Call stop_pacing() before it ends.
	 * @param rate_mbit Mbit/s of IP packets for each client, up to UdpPacer::MAX_RATE_MBIT.
	 */
	void pace_udp(loop::EventLoop& loop, std::uint32_t rate_mbit);

	/** @brief Drops the packets that still wait and sends without a limit from now on. */
	void stop_pacing() noexcept;

	/** @return Packets dropped because too many already waited for their time. */
	[[nodiscard]] std::uint64_t pacing_dropped() const noexcept;

	/**
	 * @brief Queues an IP packet on the channel the client last sent data on. In TCP mode it's
	 *        dropped when more than TCP_HIGH_WATER bytes wait for the session, and in UDP mode when
	 *        the client's pacing queue is full.
	 * @param session Session in the table.
	 * @param packet The IP packet, with headroom and tailroom. Consumed.
	 * @return false when it was dropped. The session's counters say so too.
	 */
	bool send_packet(DataSession& session, BufferPtr packet) noexcept;

	/**
	 * @brief Queues a control message over TCP. It is never dropped.
	 * @param session Session in the table.
	 * @param message Message.
	 * @return Err::ok, Err::invalid when it can't be encoded, or the error of TlsSession::write(),
	 *         which ends the session.
	 */
	Err send_control(DataSession& session, const ctrl::Message& message);

	/**
	 * @brief Queues a control message over UDP, i.e. UDP_PROBE_PONG, to the session's UDP peer.
	 * @param session Session in the table.
	 * @param message Message.
	 * @param buffer An empty buffer to build it in. Consumed.
	 * @return Err::ok, Err::invalid when it doesn't fit, or the error of PacketCodec::seal().
	 */
	Err send_control_udp(DataSession& session, const ctrl::Message& message, BufferPtr buffer);

	/**
	 * @brief Marks a session's TLS output for the next flush(), e.g. after a handshake step.
	 * @param session Session in the table.
	 */
	void mark_tls_output(const DataSession& session);

	/**
	 * @brief Sends everything queued. UDP datagrams that the kernel refuses, usually because the
	 *        socket buffer is full, are dropped. Their session counts them as dropped, not as sent.
	 */
	void flush() noexcept;

	/**
	 * @brief Writes a session's TLS output now. For a session that isn't in the table: during its
	 *        handshake, or when its login is refused.
	 * @param session Session with a TCP connection.
	 */
	void write_now(DataSession& session) noexcept;

	/** @return UDP datagrams the kernel refused, of all sessions and also control messages. */
	[[nodiscard]] std::uint64_t refused() const noexcept;

	/**
	 * @brief Bytes waiting to go to a session over TCP.
	 * @param session Session.
	 * @return TLS output not yet written, plus libuv's write queue.
	 */
	[[nodiscard]] static std::size_t tcp_backlog(const DataSession& session) noexcept;

private:
	struct Datagram
	{
		BufferPtr buffer;
		sockaddr_in peer{};
		std::uint32_t counted_for = 0; /**< session_id whose tx_packets has it; 0: control. */
	};

	/** @brief Seals and queues a packet now, on the channel of the session. @return false when dropped. */
	bool send_now(DataSession& session, BufferPtr packet) noexcept;
	/** @brief Sends the paced packets whose time has come, and sets the timer for the rest. */
	void release_paced() noexcept;
	void send_paced(std::uint32_t session_id, BufferPtr packet) noexcept;
	void queue_datagram(DataSession& session, BufferPtr buffer, PacketKind kind) noexcept;
	void flush_udp() noexcept;
	void count_refused(const Datagram& datagram) noexcept;
	[[nodiscard]] std::size_t record_size(const DataSession& session) const noexcept;
	/**
	 * @brief Gives the gathered frames to their session's TLS. They are dropped when that session
	 *        has ended.
	 * @return Err::ok, or the error of TlsSession::write(), which ends the session.
	 */
	Err write_record() noexcept;

	const SessionTable& sessions_;
	int udp_fd_;
	os::UdpSender udp_sender_{ false };
	std::array<Datagram, proto::IO_BATCH> datagrams_;
	std::size_t datagram_count_ = 0;
	std::uint64_t refused_ = 0;
	std::vector<std::uint32_t> tcp_pending_; // session_ids with TLS output to write
	std::vector<std::uint8_t> encoded_;      // reused for control messages
	std::vector<std::uint8_t> record_;       // data frames for one SSL_write; never reallocates
	std::uint32_t record_owner_ = 0;         // session_id the frames in record_ are for
	Logger* logger_ = nullptr;
	std::unique_ptr<UdpPacer> pacer_;     // empty: no limit
	std::unique_ptr<loop::Timer> pacing_; // set together with pacer_
	bool pacing_armed_ = false;
};

} // namespace vpn::server

#endif // VPN_SERVER_SERVER_SENDER_HPP
