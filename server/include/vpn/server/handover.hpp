/**
 * @file handover.hpp
 * @brief Packets that one worker read from vpns0 for another worker's session
 *        (SRD/docs/09-server-architecture.md §5).
 *
 * The packet is copied into a fixed slot, so pool buffers never cross threads. A full or closed
 * queue drops the packet.
 */
#ifndef VPN_SERVER_HANDOVER_HPP
#define VPN_SERVER_HANDOVER_HPP

#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/protocol.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <mutex>
#include <span>
#include <vector>

namespace vpn::server
{

/** The queue into one worker. push() may be called from any thread, the rest from the worker. */
class HandoverQueue
{
public:
	/** Called on the worker's thread for each packet. The span is valid during the call only. */
	using Handler = std::function<void(std::span<const std::uint8_t>)>;

	static constexpr std::size_t DEFAULT_CAPACITY = 256;

	/**
	 * @brief Allocates every slot.
	 * @param capacity Number of packets the queue holds, at least 1.
	 */
	explicit HandoverQueue(std::size_t capacity = DEFAULT_CAPACITY);

	HandoverQueue(const HandoverQueue&) = delete;
	HandoverQueue& operator=(const HandoverQueue&) = delete;

	/**
	 * @brief Starts delivering packets, beginning with those already queued. Call once, on the
	 *        worker's thread.
	 * @param loop The worker's loop.
	 * @param handler Packet handler. It must not throw.
	 * @return Err::ok, Err::invalid when called twice, or Err::io when libuv fails.
	 */
	Err attach(loop::EventLoop& loop, Handler handler);

	/** @brief Stops delivering for good. Call on the worker's thread, before its loop ends. */
	void detach() noexcept;

	/** @brief Refuses every later packet. Call from any thread, e.g. when the server stops. */
	void close() noexcept;

	/**
	 * @brief Copies a packet into the queue and wakes the worker.
	 * @param packet IP packet of at most MAX_MTU bytes.
	 * @return false when it was dropped: too large, queue full, or queue closed.
	 */
	bool push(std::span<const std::uint8_t> packet) noexcept;

	/** @return Number of packets dropped because the queue was full. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	struct Slot
	{
		std::array<std::uint8_t, proto::MAX_MTU> data{};
		std::size_t size = 0;
	};

	static void on_wakeup(uv_async_t* handle) noexcept;
	void deliver() noexcept;

	mutable std::mutex mutex_;
	std::vector<Slot> slots_;
	std::size_t head_ = 0;  // oldest packet
	std::size_t count_ = 0; // packets in the queue
	std::uint64_t dropped_ = 0;
	bool closed_ = false;
	bool detached_ = false;
	loop::HandlePtr<uv_async_t> wakeup_;
	Handler handler_;
};

} // namespace vpn::server

#endif // VPN_SERVER_HANDOVER_HPP
