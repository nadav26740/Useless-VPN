/**
 * @file udp_pacer.hpp
 * @brief Spreads the packets for each client over time (SRD/docs/09-server-architecture.md §5).
 *
 * TCP inside the tunnel sends large bursts, and a UDP socket passes them on at the speed of the
 * server's own link. Some client links lose packets then. Each client has a queue here that empties
 * at the rate of `limits.udp_rate_mbit`. A full queue drops the packet, as a router would, so the
 * TCP inside slows down.
 */
#ifndef VPN_SERVER_UDP_PACER_HPP
#define VPN_SERVER_UDP_PACER_HPP

#include "vpn/buffer.hpp"
#include "vpn/server/slots.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <utility>
#include <vector>

namespace vpn::server
{

/** One worker's queues. The caller gives the time, so nothing here reads a clock. Not thread-safe. */
class UdpPacer
{
public:
	static constexpr std::uint32_t MAX_RATE_MBIT = 100000;
	/** Most packets that wait for all clients of a worker. Each holds a pool buffer. */
	static constexpr std::size_t MAX_QUEUED = 4096;
	/** Bounds of the packets that wait for one client. In between it is QUEUE_MS at full rate. */
	static constexpr std::size_t MIN_CLIENT_QUEUE = 64;
	static constexpr std::size_t MAX_CLIENT_QUEUE = 1024;
	static constexpr std::uint64_t QUEUE_MS = 25;
	/** How much a client that had nothing waiting may send at once, as time at full rate. */
	static constexpr std::uint64_t IDLE_CREDIT_NS = 1'000'000;
	/** The same for a client with packets waiting: it makes up for a late timer. */
	static constexpr std::uint64_t BUSY_CREDIT_NS = 4'000'000;

	/** @param rate_mbit Rate of each client in Mbit/s of IP packets, 1 to MAX_RATE_MBIT. */
	explicit UdpPacer(std::uint32_t rate_mbit);

	/**
	 * @brief Puts a packet at the end of its client's queue.
	 * @param session_id The client's session. Packets of an earlier session in its slot are dropped.
	 * @param packet The packet. Consumed.
	 * @param now_ns Monotonic time.
	 * @return false when it was dropped: a queue is full, or there is no memory for it.
	 */
	bool push(std::uint32_t session_id, BufferPtr packet, std::uint64_t now_ns) noexcept;

	/**
	 * @brief Takes out every packet whose time has come, in order for each client.
	 * @param now_ns Monotonic time.
	 * @param send Called as send(session_id, BufferPtr). It must not throw or use the pacer.
	 */
	template <class Send>
	void release(std::uint64_t now_ns, Send&& send) noexcept
	{
		for (std::size_t i = 0; active_.size() > i;)
		{
			Client& client = clients_[active_[i]];

			refill(client, now_ns, BUSY_CREDIT_NS);
			while (0 != client.count && 0 < client.credit)
			{
				BufferPtr packet = pop(client);

				client.credit -= cost(packet->data().size());
				send(client.session_id, std::move(packet));
			}
			if (0 != client.count)
			{
				++i;
				continue;
			}
			active_[i] = active_.back();
			active_.pop_back();
		}
	}

	/**
	 * @brief Takes out all packets of one client at once, e.g. when it has moved to TCP.
	 * @param session_id The client's session.
	 * @param send As for release().
	 */
	template <class Send>
	void drain(std::uint32_t session_id, Send&& send) noexcept
	{
		Client& client = clients_[slot_of(session_id)];

		while (session_id == client.session_id && 0 != client.count)
		{
			send(session_id, pop(client));
		}
	}

	/** @return Packets waiting, of all clients. */
	[[nodiscard]] std::size_t queued() const noexcept;

	/** @return Packets dropped by push(). */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

	/** @return Most packets that can wait for one client at this rate. */
	[[nodiscard]] std::size_t client_queue() const noexcept;

	/**
	 * @return Nanoseconds until the first waiting packet may go, counted from the last release().
	 *         0 when nothing waits.
	 */
	[[nodiscard]] std::uint64_t wait_ns() const noexcept;

private:
	struct Client
	{
		std::uint32_t session_id = 0;
		std::vector<BufferPtr> ring; // allocated with the client's first packet
		std::size_t head = 0;
		std::size_t count = 0;
		std::int64_t credit = 0; // 1/1000 bit: what 1 Mbit/s carries in 1 ns. Below 0: a debt
		std::uint64_t refilled_ns = 0;
	};

	/** @return What a packet of so many bytes takes from the credit. */
	[[nodiscard]] static std::int64_t cost(std::size_t bytes) noexcept;
	void refill(Client& client, std::uint64_t now_ns, std::uint64_t limit_ns) const noexcept;
	[[nodiscard]] BufferPtr pop(Client& client) noexcept;

	std::uint32_t rate_mbit_;
	std::size_t client_queue_;
	std::array<Client, SLOT_COUNT> clients_;
	std::vector<std::uint8_t> active_; // slots with packets waiting; never reallocates
	std::size_t queued_ = 0;
	std::uint64_t dropped_ = 0;
};

} // namespace vpn::server

#endif // VPN_SERVER_UDP_PACER_HPP
