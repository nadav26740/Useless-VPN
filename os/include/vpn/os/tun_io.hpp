/**
 * @file tun_io.hpp
 * @brief Reads and writes of a TUN queue, with or without offloads (IFF_VNET_HDR, vpn/offload.hpp).
 *        The client's tun0 and the server's vpns0 queues use them the same way
 *        (SRD/docs/03-client-architecture.md §3, SRD/docs/09-server-architecture.md §5).
 *
 * Without offloads a read or a write is one IP packet. With offloads every read and write starts
 * with a virtio-net header: a read can be a TCP or UDP super-packet of up to 64 KB, which TunReader
 * cuts into segments, and TunWriter joins consecutive TCP segments or UDP datagrams of one flow into
 * one write.
 */
#ifndef VPN_OS_TUN_IO_HPP
#define VPN_OS_TUN_IO_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/offload.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>
#include <sys/uio.h>
#include <vector>

namespace vpn::os
{

/** Reads IP packets from a non-blocking TUN queue in bursts. Single-threaded. */
class TunReader
{
public:
	/**
	 * Takes one packet, in a pool buffer with TAG_SIZE bytes of tailroom left for sealing.
	 * @return false to end the burst at once, for example when the owner stopped reading.
	 */
	using Sink = std::function<bool(BufferPtr packet)>;

	/**
	 * @param pool Buffers for the packets. Must outlive the reader.
	 * @param offload The queue has IFF_VNET_HDR and offloads.
	 * @param sink Gets every packet.
	 * @throws std::bad_alloc when @p offload and the 64 KB read buffer can't be allocated.
	 */
	TunReader(BufferPool& pool, bool offload, Sink sink);

	/**
	 * @brief Reads until about IO_BATCH packets are out (the segments of a super-packet count one
	 *        each), until EAGAIN, until the pool is empty, or until the sink returns false. Packets
	 *        that aren't IP packets the reader understands are dropped and counted.
	 * @param fd The TUN queue.
	 * @return Err::ok; Err::io for a read error other than EAGAIN or EINTR: the queue is unusable.
	 *         Exceptions from the sink pass through.
	 */
	Err read_burst(int fd);

	/** @return Packets dropped: unknown offloads, bad checksum positions, no free buffer. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	Err read_burst_plain(int fd);
	Err read_burst_offload(int fd);
	/** @return How many segments the super-packet in super_ had, routed or dropped; at least 1. */
	std::size_t split(const offload::VnetHeader& header, std::size_t size, bool& more);

	BufferPool& pool_;
	Sink sink_;
	std::vector<std::uint8_t> super_; // with offloads: a read too big for a pool buffer
	offload::GsoSplitter splitter_;
	std::uint64_t dropped_ = 0;
};

/** Writes IP packets to a non-blocking TUN queue. Single-threaded. */
class TunWriter
{
public:
	/**
	 * @param offload The queue has IFF_VNET_HDR and offloads: TCP segments and UDP datagrams are
	 *        joined until flush().
	 * @throws std::bad_alloc when @p offload and the 64 KB join buffer can't be allocated.
	 */
	explicit TunWriter(bool offload);

	/**
	 * @brief Writes a packet. With offloads a TCP or UDP packet may be kept instead, to be written with
	 *        the next ones by flush(); a packet that can't be joined first writes what was kept, so
	 *        the order stays.
	 * @param fd The TUN queue.
	 * @param packet One IP packet. It may change or go away after the call.
	 * @return Err::ok when written or kept; Err::again when dropped because the queue is full, as a
	 *         full link would; Err::io for any other write error: the queue is unusable.
	 */
	Err write(int fd, std::span<const std::uint8_t> packet) noexcept;

	/**
	 * @brief Writes the kept segments as one packet. If the kernel refuses it (EINVAL), they are
	 *        written one by one and joining stops for good: the refusal says something about the
	 *        kernel, not about the packet. After a refused UDP packet only UDP isn't joined any more:
	 *        kernels before 6.2 know TCP super-packets only.
	 * @param fd The TUN queue.
	 * @return Err::ok (a full queue drops them); Err::io for any other write error.
	 */
	Err flush(int fd) noexcept;

	/** @brief Forgets the kept segments without writing them. */
	void discard() noexcept;

	/** @return Whether TCP segments are still joined: false without offloads, or after a refusal. */
	[[nodiscard]] bool coalescing() const noexcept;

	/** @return Packets written, counting each segment of a joined write. */
	[[nodiscard]] std::uint64_t written() const noexcept;

	/** @return The IP bytes of the packets written: each segment of a joined write as it came. */
	[[nodiscard]] std::uint64_t written_bytes() const noexcept;

	/** @return Packets dropped: a full queue, or a segment the kernel refused. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	Err write_alone(int fd, std::span<const std::uint8_t> packet, bool refusable) noexcept;
	/**
	 * @return Err::ok when written; Err::again when the queue is full; Err::invalid for EINVAL when
	 *         @p refusable; Err::io otherwise.
	 */
	Err put(int fd, std::span<const iovec> parts, bool refusable) noexcept;

	std::unique_ptr<offload::Coalescer> coalescer_; // only with offloads
	bool coalesce_ = true;
	std::uint64_t written_ = 0;
	std::uint64_t written_bytes_ = 0;
	std::uint64_t dropped_ = 0;
};

} // namespace vpn::os

#endif // VPN_OS_TUN_IO_HPP
