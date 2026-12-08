/**
 * @file client_receiver.hpp
 * @brief Packets from the clients (SRD/docs/09-server-architecture.md §5).
 *
 * UDP datagrams are read here. TCP frames come out of the session's TLS stream, which the session
 * reads, and are passed to on_tcp_data(). Every IP packet goes through the anti-spoof check, then
 * to vpns0 or, between clients, to the TunRouter.
 */
#ifndef VPN_SERVER_CLIENT_RECEIVER_HPP
#define VPN_SERVER_CLIENT_RECEIVER_HPP

#include "vpn/buffer.hpp"
#include "vpn/control_msg.hpp"
#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/offload.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/tun_router.hpp"

#include <cstdint>
#include <functional>
#include <memory>
#include <sys/uio.h>
#include <span>

namespace vpn::server
{

/** Called for a control message that arrived over UDP, i.e. UDP_PROBE. */
using UdpControlHandler = std::function<void(DataSession&, const ctrl::Message&)>;

/**
 * @brief Checks that an IP packet comes from the session's own address.
 * @param packet IPv4 or IPv6 packet.
 * @param session Session that sent it.
 * @return true when the source is the session's tunnel address.
 */
[[nodiscard]] bool source_is_own(std::span<const std::uint8_t> packet,
                                 const DataSession& session) noexcept;

/** Receives for one worker. Runs on its thread. */
class ClientReceiver
{
public:
	/**
	 * @brief Creates a receiver. All references must outlive it.
	 * @param sessions This worker's sessions.
	 * @param pool This worker's buffers.
	 * @param router This worker's router, for packets between clients.
	 * @param allow_client_to_client Whether clients may reach each other.
	 */
	ClientReceiver(SessionTable& sessions, BufferPool& pool, TunRouter& router,
	               bool allow_client_to_client);

	ClientReceiver(const ClientReceiver&) = delete;
	ClientReceiver& operator=(const ClientReceiver&) = delete;

	/**
	 * @brief Starts reading the worker's UDP socket and writing to its vpns0 queue.
	 * @param loop The worker's loop.
	 * @param udp_fd Non-blocking UDP socket. The receiver doesn't own it.
	 * @param tun_fd Non-blocking TUN queue. The receiver doesn't own it.
	 * @param on_control Handles UDP_PROBE.
	 * @param on_fatal Called when writing to vpns0 fails with anything but EAGAIN or EINTR.
	 * @param tun_offload The queue has TCP offloads (ServerNetworkSetup::tun_offload()): packets go
	 *        after a virtio-net header, and consecutive segments of one TCP flow are joined into
	 *        one write. They are written by flush_tun(), which start() calls after every burst.
	 * @return Err::ok; Err::io when libuv fails; Err::no_memory without the 64 KB write buffer.
	 */
	Err start(loop::EventLoop& loop, int udp_fd, int tun_fd, UdpControlHandler on_control,
	          FatalHandler on_fatal, bool tun_offload = false);

	/** @brief Stops reading. Call on the worker's thread before the loop ends. */
	void stop() noexcept;

	/**
	 * @brief Handles the content of a data frame from a session's TLS stream. Makes the session
	 *        send its data over TCP from now on. With offloads, call flush_tun() after the frames
	 *        of one read.
	 * @param session Session that sent it.
	 * @param packet IP packet.
	 */
	void on_tcp_data(DataSession& session, std::span<const std::uint8_t> packet) noexcept;

	/**
	 * @brief Handles one UDP datagram. start() calls it for everything it reads.
	 * @param datagram Datagram with its session_id. Consumed.
	 * @param source Sender's address.
	 * @param now_ms The worker loop's time.
	 */
	void on_datagram(BufferPtr datagram, const sockaddr_in& source, std::uint64_t now_ms) noexcept;

	/** @return Datagrams dropped because no session fits or they aren't authentic. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

	/**
	 * @brief With offloads, writes the TCP segments joined since the last flush. If the kernel
	 *        refuses the joined packet, its segments are written one by one and joining stops for
	 *        good on this worker. Without offloads it does nothing: every packet is written at once.
	 */
	void flush_tun() noexcept;

	/** @return false once the kernel refused a joined packet: segments are written alone. */
	[[nodiscard]] bool coalescing() const noexcept;

private:
	void forward(DataSession& session, BufferPtr packet) noexcept;
	void write_tun(std::span<const std::uint8_t> packet) noexcept;
	void write_alone(std::span<const std::uint8_t> packet, bool refusable) noexcept;
	/**
	 * @brief Writes one packet to vpns0. A full queue drops it, as a full link would.
	 * @param refusable EINVAL is returned instead of being fatal.
	 * @return 0, or EINVAL when @p refusable and the kernel refused it. Other errors stop the
	 *         receiver and call on_fatal.
	 */
	int write_parts(std::span<iovec> parts, bool refusable) noexcept;
	void read_burst() noexcept;

	SessionTable& sessions_;
	BufferPool& pool_;
	TunRouter& router_;
	bool allow_client_to_client_;
	UdpControlHandler on_control_;
	FatalHandler on_fatal_;
	int udp_fd_ = -1;
	int tun_fd_ = -1;
	loop::HandlePtr<uv_poll_t> poll_;
	std::uint64_t dropped_ = 0;
	std::unique_ptr<offload::TcpCoalescer> coalescer_; // only with offloads
	bool coalesce_ = true;
};

} // namespace vpn::server

#endif // VPN_SERVER_CLIENT_RECEIVER_HPP
