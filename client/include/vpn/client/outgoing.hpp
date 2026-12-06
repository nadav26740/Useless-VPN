/**
 * @file outgoing.hpp
 * @brief The client's tun0 side (SRD/docs/03-client-architecture.md §3): packets read from tun0
 *        go to the Sender in bursts, and packets from the server are written to tun0.
 */
#ifndef VPN_CLIENT_OUTGOING_HPP
#define VPN_CLIENT_OUTGOING_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"

#include <cstdint>
#include <functional>
#include <span>

namespace vpn::client
{

/** Reads and writes tun0. Runs on the network thread. */
class OutgoingModule
{
public:
	/** One packet read from tun0, in a pool buffer with headroom. */
	using Packet = std::function<void(BufferPtr packet)>;
	/** A burst of reads is over: time to flush. */
	using BurstDone = std::function<void()>;
	/** A read error other than EAGAIN or EINTR. Reading has stopped. */
	using Fatal = std::function<void(const char* reason)>;

	/**
	 * @param loop The network thread's loop. Must outlive the module.
	 * @param pool Buffers for packets. Must outlive the module.
	 */
	OutgoingModule(loop::EventLoop& loop, BufferPool& pool);

	OutgoingModule(const OutgoingModule&) = delete;
	OutgoingModule& operator=(const OutgoingModule&) = delete;

	/**
	 * @brief Starts reading tun0.
	 * @param tun_fd Non-blocking tun0 fd, lent by main. Never closed here.
	 * @param on_packet Called for every packet.
	 * @param on_burst_done Called after every burst.
	 * @param on_fatal Called once for a read error.
	 * @return Err::ok; Err::invalid when already started; Err::io when libuv fails.
	 */
	Err start(int tun_fd, Packet on_packet, BurstDone on_burst_done, Fatal on_fatal);

	/** @brief Stops reading. write() fails afterwards. */
	void stop() noexcept;

	/** @return Whether start() succeeded and stop() wasn't called. */
	[[nodiscard]] bool started() const noexcept;

	/**
	 * @brief Writes a packet from the server to tun0.
	 * @param packet One IP packet.
	 * @return Err::ok; Err::again when it was dropped (tun0 is full, or not started); Err::io for
	 *         any other write error: the client must terminate.
	 */
	Err write(std::span<const std::uint8_t> packet) noexcept;

	/** @return Packets dropped. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

	/** @return Packets written to tun0. */
	[[nodiscard]] std::uint64_t written() const noexcept;

private:
	void read_burst() noexcept;

	loop::EventLoop& loop_;
	BufferPool& pool_;
	int tun_fd_ = -1;
	loop::HandlePtr<uv_poll_t> poll_;
	Packet on_packet_;
	BurstDone on_burst_done_;
	Fatal on_fatal_;
	std::uint64_t dropped_ = 0;
	std::uint64_t written_ = 0;
};

} // namespace vpn::client

#endif // VPN_CLIENT_OUTGOING_HPP
