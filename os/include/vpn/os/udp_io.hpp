/**
 * @file udp_io.hpp
 * @brief Batched UDP sends and receives with or without the kernel's UDP segmentation offloads
 *        (UDP_SEGMENT, "GSO", and UDP_GRO), shared by the client and the server
 *        (SRD/docs/03-client-architecture.md §3, SRD/docs/09-server-architecture.md §5).
 *
 * With GSO, a run of datagrams for one peer that have the same size (the last may be shorter) goes
 * to the kernel as one message, and the kernel cuts it into the same datagrams. With GRO, the kernel
 * hands over a run of datagrams of one flow as one message, which UdpReceiver cuts again. On the wire
 * every datagram is exactly what it would be without offloads.
 */
#ifndef VPN_OS_UDP_IO_HPP
#define VPN_OS_UDP_IO_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <netinet/in.h>
#include <span>

namespace vpn::os
{

/**
 * @brief Turns on UDP_GRO for a UDP socket.
 * @param fd The socket.
 * @return true when the kernel took it; false for a kernel without UDP GRO (before 5.0).
 */
[[nodiscard]] bool enable_udp_gro(int fd) noexcept;

/**
 * @param fd A UDP socket.
 * @return true when the kernel knows UDP_SEGMENT (4.18 and later).
 */
[[nodiscard]] bool udp_gso_supported(int fd) noexcept;

/**
 * Bytes asked for each tunnel UDP socket's send and receive buffers. The kernel default (about
 * 208 KB) holds under 100 full datagrams once their kernel overhead is counted: a burst bigger than
 * that is dropped, and the tunnelled TCP connections then slow down hard on links with real delay.
 */
inline constexpr int UDP_SOCKET_BUFFER = 4 * 1024 * 1024;

/**
 * @brief Enlarges a UDP socket's send and receive buffers. Tries SO_SNDBUFFORCE and
 *        SO_RCVBUFFORCE first, which need CAP_NET_ADMIN and ignore net.core.wmem_max and
 *        rmem_max; then SO_SNDBUF and SO_RCVBUF, which the kernel caps at those sysctls.
 * @param fd The socket.
 * @param bytes The size to ask for, e.g. UDP_SOCKET_BUFFER.
 * @return true when both buffers hold at least @p bytes. false when the kernel gave less, e.g.
 *         without CAP_NET_ADMIN and with small sysctl caps: the socket still works, with smaller
 *         buffers.
 */
[[nodiscard]] bool set_udp_buffers(int fd, int bytes) noexcept;

/** One datagram to send. */
struct OutDatagram
{
	std::span<const std::uint8_t> bytes;
	const sockaddr_in* peer = nullptr; /**< nullptr for a connected socket. */
};

/** Sends datagrams in batches. Single-threaded. */
class UdpSender
{
public:
	/** Most datagrams in one GSO message (UDP_MAX_SEGMENTS is 64 on older kernels). */
	static constexpr std::size_t MAX_SEGMENTS = 64;
	/** Most payload bytes in one GSO message: the largest UDP payload of IPv4. */
	static constexpr std::size_t MAX_GSO_BYTES = 65507;

	/** @param gso Join datagrams with UDP_SEGMENT. */
	explicit UdpSender(bool gso) noexcept;

	/**
	 * @brief Sends the datagrams in order, with as few system calls as it can. If the kernel
	 *        refuses a GSO message, its datagrams are sent one by one and GSO stops for good.
	 * @param fd Non-blocking UDP socket.
	 * @param datagrams At most proto::IO_BATCH datagrams.
	 * @return How many were dropped: a full socket buffer (EAGAIN) or an error drops the rest, as
	 *         UDP allows.
	 */
	std::size_t send(int fd, std::span<const OutDatagram> datagrams) noexcept;

	/** @return Whether datagrams are still joined. */
	[[nodiscard]] bool gso() const noexcept;

private:
	/** @return Datagrams sent from @p datagrams, with GSO or without. */
	std::size_t send_some(int fd, std::span<const OutDatagram> datagrams, bool gso) noexcept;

	bool gso_;
};

/** Receives datagrams in batches into pool buffers. Single-threaded. */
class UdpReceiver
{
public:
	/**
	 * Takes one datagram, in a pool buffer, with the sender's address.
	 * @return false to end the burst at once, for example when the owner stopped reading.
	 */
	using Sink = std::function<bool(BufferPtr datagram, const sockaddr_in& source)>;

	/**
	 * @param pool Buffers for the datagrams. Must outlive the receiver.
	 * @param gro The socket has UDP_GRO (enable_udp_gro()): a message can hold many datagrams.
	 * @param sink Gets every datagram.
	 * @throws std::bad_alloc when @p gro and the 64 KB read buffers can't be allocated.
	 */
	UdpReceiver(BufferPool& pool, bool gro, Sink sink);

	/**
	 * @brief Reads one burst of about proto::IO_BATCH datagrams. Truncated datagrams, and those
	 *        without a free buffer, are dropped and counted.
	 * @param fd Non-blocking UDP socket.
	 * @return How many datagrams went to the sink. Exceptions from the sink pass through.
	 */
	std::size_t read_burst(int fd);

	/** @return Datagrams dropped. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	std::size_t read_plain(int fd);
	std::size_t read_gro(int fd);

	BufferPool& pool_;
	Sink sink_;
	std::unique_ptr<std::uint8_t[]> big_; // with GRO: IO_BATCH read buffers of 64 KB
	std::uint64_t dropped_ = 0;
};

} // namespace vpn::os

#endif // VPN_OS_UDP_IO_HPP
