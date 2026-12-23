/**
 * @file sender.hpp
 * @brief The only writer to the client's sockets (SRD/docs/03-client-architecture.md §3).
 *
 * - IP packets in TCP mode are dropped **before** TLS when more than TCP_HIGH_WATER is queued.
 *   Their frames are gathered into records of up to TlsSession::MAX_RECORD bytes, so a burst of
 *   small packets costs a few SSL_write calls instead of one each. The TLS output of a burst goes
 *   out in one write.
 * - IP packets in UDP mode are sealed in place and sent with one sendmmsg per burst.
 * - Control messages go over TCP at once and are never dropped. UDP_PROBE goes over UDP.
 */
#ifndef VPN_CLIENT_SENDER_HPP
#define VPN_CLIENT_SENDER_HPP

#include "vpn/buffer.hpp"
#include "vpn/client/net_messages.hpp"
#include "vpn/client/transport.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/error.hpp"
#include "vpn/packet.hpp"
#include "vpn/tls_session.hpp"

#include <cstdint>
#include <vector>

namespace vpn::client
{

/** Sends for one session. Runs on the network thread. */
class Sender
{
public:
	/**
	 * All references must outlive the sender.
	 * @throws std::bad_alloc when the record buffer can't be allocated.
	 */
	Sender(TcpTransport& tcp, UdpTransport& udp, TlsSession& tls, PacketCodec& codec,
	       BufferPool& pool);

	Sender(const Sender&) = delete;
	Sender& operator=(const Sender&) = delete;

	/** @param session_id From TUN_CONFIG: the prefix of every datagram. */
	void set_session_id(std::uint32_t session_id) noexcept;

	/** @param transport Where IP packets go from now on. */
	void set_transport(DataTransport transport) noexcept;

	/**
	 * @brief Sends a control message over TCP now, after the data frames queued before it.
	 * @param message The message.
	 * @return Err::ok; Err::invalid when it can't be encoded; Err::closed when TLS or the
	 *         connection refuses it: the connection is lost.
	 */
	Err send_control(const ctrl::Message& message);

	/**
	 * @brief Seals a control message (UDP_PROBE) under the current send key and sends it now.
	 * @param message The message.
	 * @return Err::ok; Err::again when no buffer is free; Err::closed at the counter limit: the
	 *         session must reconnect; another error when it can't be sealed.
	 */
	Err send_udp_control(const ctrl::Message& message);

	/**
	 * @brief Queues an IP packet on the current transport. flush() sends the burst.
	 * @param packet The packet, with the pool's headroom.
	 * @return Err::ok; Err::again when it was dropped (full TCP queue, no keys); Err::closed when
	 *         the session must reconnect (TLS broke, or the UDP counter limit).
	 */
	Err send_packet(BufferPtr packet) noexcept;

	/**
	 * @brief Sends what was queued: the gathered frames, the TLS output and the UDP burst.
	 * @return Err::ok, or Err::closed when TLS or the TCP connection refuses the write.
	 */
	Err flush() noexcept;

	/** @return IP packets dropped before they reached a transport. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

	/** @return IP packets sent to the server, without those the UDP socket refused. */
	[[nodiscard]] std::uint64_t sent() const noexcept;

	/** @return The IP bytes of the packets in sent(), before framing and sealing. */
	[[nodiscard]] std::uint64_t sent_bytes() const noexcept;

private:
	/**
	 * @brief Gives the gathered frames to TLS as one record.
	 * @return Err::ok, or Err::closed when TLS refuses them.
	 */
	Err write_record() noexcept;

	TcpTransport& tcp_;
	UdpTransport& udp_;
	TlsSession& tls_;
	PacketCodec& codec_;
	BufferPool& pool_;
	std::uint32_t session_id_ = 0;
	DataTransport transport_ = DataTransport::tcp;
	std::vector<std::uint8_t> encoded_;
	std::vector<std::uint8_t> record_; // data frames for the next SSL_write; never reallocates
	std::uint64_t dropped_ = 0;
	std::uint64_t sent_ = 0;
	std::uint64_t sent_bytes_ = 0;
};

} // namespace vpn::client

#endif // VPN_CLIENT_SENDER_HPP
