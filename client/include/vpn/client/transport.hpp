/**
 * @file transport.hpp
 * @brief The client's sockets: the TCP connection that carries TLS, and the UDP socket for
 *        encrypted packets (SRD/docs/03-client-architecture.md §3). They move bytes only.
 *
 * No callback runs after close() or the destructor. A callback may close its own transport, but
 * the owner must keep the object alive until the callback has returned.
 */
#ifndef VPN_CLIENT_TRANSPORT_HPP
#define VPN_CLIENT_TRANSPORT_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/os/udp_io.hpp"
#include "vpn/protocol.hpp"
#include "vpn/unique_fd.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <span>
#include <vector>

namespace vpn::client
{

/** The TCP connection to the server. Runs on the network thread. */
class TcpTransport
{
public:
	/** Called once: Err::ok when connected, Err::io when the connection failed. */
	using Connected = std::function<void(Err result)>;
	/** Bytes from the server. */
	using Received = std::function<void(std::span<const std::uint8_t> bytes)>;
	/** The server closed the connection, or it broke. */
	using Ended = std::function<void(const char* reason)>;

	/** @param loop The network thread's loop. Must outlive the transport. */
	explicit TcpTransport(loop::EventLoop& loop);

	/** @brief Closes at once. Queued writes are lost. */
	~TcpTransport();

	TcpTransport(const TcpTransport&) = delete;
	TcpTransport& operator=(const TcpTransport&) = delete;

	/**
	 * @brief Starts connecting. Reading starts when the connection is up.
	 * @param server Server address and port.
	 * @param on_connected Called once with the result.
	 * @param on_received Called for every read.
	 * @param on_ended Called once when the connection ends.
	 * @return Err::ok; Err::invalid when already used; Err::io when libuv refuses.
	 */
	Err connect(const sockaddr_in& server, Connected on_connected, Received on_received,
	            Ended on_ended);

	/**
	 * @brief Queues bytes. A failure shows up later as on_ended.
	 * @param bytes Bytes to send.
	 * @return Err::ok, or Err::closed when the connection is closed or the write can't start.
	 */
	Err write(std::vector<std::uint8_t> bytes) noexcept;

	/** @return Bytes libuv still holds: queued, but not yet written to the socket. */
	[[nodiscard]] std::size_t queued() const noexcept;

	/**
	 * @brief Closes after the queued bytes are out, or after linger_ms. No callback runs after.
	 * @param linger_ms The longest wait.
	 */
	void close(std::uint64_t linger_ms) noexcept;

private:
	struct ConnectRequest
	{
		uv_connect_t request{};
		TcpTransport* owner = nullptr; /**< nullptr when the transport is gone. */
	};

	void on_connect(int status) noexcept;
	void on_read(ssize_t size) noexcept;
	void forget_connect() noexcept;

	loop::EventLoop& loop_;
	loop::HandlePtr<uv_tcp_t> tcp_;
	ConnectRequest* connecting_ = nullptr; /**< Owned by libuv until its callback. */
	bool connected_ = false;
	Connected on_connected_;
	Received on_received_;
	Ended on_ended_;
	std::array<char, 16384> received_{};
};

/** A connected UDP socket to the server. Runs on the network thread. */
class UdpTransport
{
public:
	/** A datagram from the server, in a pool buffer. */
	using Received = std::function<void(BufferPtr datagram)>;
	/** The datagrams of one read are all handled. */
	using BurstDone = std::function<void()>;

	/**
	 * @param loop The network thread's loop. Must outlive the transport.
	 * @param pool Buffers for received datagrams. Must outlive the transport.
	 */
	UdpTransport(loop::EventLoop& loop, BufferPool& pool);

	UdpTransport(const UdpTransport&) = delete;
	UdpTransport& operator=(const UdpTransport&) = delete;

	/**
	 * @brief Opens the socket, connects it to the server and starts reading.
	 * @param server Server address and UDP port.
	 * @param on_received Called for every datagram.
	 * @param on_burst_done Called after the datagrams of each read, and after every IO_BATCH of a
	 *        bigger GRO read, unless the transport closed meanwhile. May be empty.
	 * @param offload Use UDP GSO and GRO when the kernel has them (vpn/os/udp_io.hpp).
	 * @return Err::ok; Err::invalid when already open; Err::io when a system call fails;
	 *         Err::no_memory without the GRO read buffers.
	 */
	Err open(const sockaddr_in& server, Received on_received, BurstDone on_burst_done = {},
	         bool offload = false);

	/**
	 * @brief Queues a datagram for the next flush(). A full batch is sent at once.
	 * @param datagram The finished datagram.
	 * @param ip_bytes Size of the IP packet in it, 0 for a control message.
	 */
	void queue(BufferPtr datagram, std::size_t ip_bytes = 0) noexcept;

	/** @brief Sends the queued datagrams with sendmmsg. Those that don't fit are dropped. */
	void flush() noexcept;

	/** @brief Closes the socket. Queued datagrams are dropped. */
	void close() noexcept;

	/** @return Whether the socket is open. */
	[[nodiscard]] bool is_open() const noexcept;

	/** @return Datagrams dropped: not sent, or truncated on receive. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

	/** @return IP packets that queue() took and that were never sent. dropped() has them too. */
	[[nodiscard]] std::uint64_t unsent() const noexcept;

	/** @return The IP bytes of the packets in unsent(). */
	[[nodiscard]] std::uint64_t unsent_bytes() const noexcept;

	/** @return Name of the interface the socket sends through, or empty when it isn't known. */
	[[nodiscard]] std::string interface() const;

	/** @return Whether datagrams are sent with UDP GSO and received with UDP GRO. */
	[[nodiscard]] bool offload() const noexcept;

private:
	void read_burst() noexcept;
	/** @return false once the transport closed. @p count: datagrams received so far. */
	bool deliver(BufferPtr datagram, std::size_t count) noexcept;
	void burst_done() noexcept;
	void count_unsent(std::size_t ip_bytes) noexcept;

	loop::EventLoop& loop_;
	BufferPool& pool_;
	UniqueFd fd_;
	loop::HandlePtr<uv_poll_t> poll_;
	Received on_received_;
	BurstDone on_burst_done_;
	os::UdpSender sender_{ false };
	std::unique_ptr<os::UdpReceiver> receiver_;
	bool gro_ = false;
	std::array<BufferPtr, proto::IO_BATCH> queued_;
	std::array<std::size_t, proto::IO_BATCH> queued_bytes_{}; /**< ip_bytes of each in queued_. */
	std::size_t queued_count_ = 0;
	std::uint64_t dropped_ = 0;
	std::uint64_t unsent_ = 0;
	std::uint64_t unsent_bytes_ = 0;
};

} // namespace vpn::client

#endif // VPN_CLIENT_TRANSPORT_HPP
