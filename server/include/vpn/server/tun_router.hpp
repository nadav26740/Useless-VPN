/**
 * @file tun_router.hpp
 * @brief Packets from vpns0 to the clients (SRD/docs/09-server-architecture.md §5).
 *
 * Each worker reads its own vpns0 queue. A packet for one of its sessions is sent at once. A packet
 * for another worker's session is copied into that worker's HandoverQueue.
 */
#ifndef VPN_SERVER_TUN_ROUTER_HPP
#define VPN_SERVER_TUN_ROUTER_HPP

#include "vpn/buffer.hpp"
#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/offload.hpp"
#include "vpn/server/data_session.hpp"
#include "vpn/server/server_sender.hpp"
#include "vpn/server/slots.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <vector>

namespace vpn::server
{

/** Where the VPN's addresses are. */
struct VpnNetwork
{
	TunConfig::Ip4 subnet{};                               /**< The /24, last octet 0. */
	std::optional<std::array<std::uint8_t, 16>> subnet6; /**< The /64, when IPv6 is on. */
};

/**
 * @brief Finds the client that an IP packet is for.
 * @param packet IPv4 or IPv6 packet.
 * @param network The VPN's subnets.
 * @return The client's slot, or nullopt for a malformed packet or any other address, the server's
 *         own included.
 */
[[nodiscard]] std::optional<std::uint8_t> destination_slot(std::span<const std::uint8_t> packet,
                                                           const VpnNetwork& network) noexcept;

/** Gives a packet to another worker. @return false when it was dropped. */
using Handover = std::function<bool(std::uint8_t worker, std::span<const std::uint8_t> packet)>;

/** Called once when vpns0 fails. The server must stop. */
using FatalHandler = std::function<void(const char* reason)>;

/** Routes packets to the clients of all workers. Runs on one worker's thread. */
class TunRouter
{
public:
	/**
	 * @brief Creates a router. All references must outlive it.
	 * @param worker Index of this worker.
	 * @param network The VPN's subnets.
	 * @param owners Owner of each slot.
	 * @param sessions This worker's sessions.
	 * @param pool This worker's buffers.
	 * @param sender This worker's sender.
	 * @param handover Gives packets to other workers.
	 */
	TunRouter(std::uint8_t worker, const VpnNetwork& network, const SlotOwners& owners,
	          SessionTable& sessions, BufferPool& pool, ServerSender& sender, Handover handover);

	TunRouter(const TunRouter&) = delete;
	TunRouter& operator=(const TunRouter&) = delete;

	/**
	 * @brief Starts reading packets from the worker's vpns0 queue.
	 * @param loop The worker's loop.
	 * @param tun_fd Non-blocking TUN queue. The router doesn't own it.
	 * @param on_fatal Called when reading fails with anything but EAGAIN or EINTR.
	 * @param tun_offload The queue has TCP offloads (ServerNetworkSetup::tun_offload()): packets
	 *        come after a virtio-net header, TCP packets of up to 64 KB are cut into segments, and
	 *        checksums the kernel left are completed.
	 * @return Err::ok; Err::io when libuv fails; Err::no_memory without the 64 KB read buffer.
	 */
	Err start(loop::EventLoop& loop, int tun_fd, FatalHandler on_fatal, bool tun_offload = false);

	/** @brief Stops reading. Call on the worker's thread before the loop ends. */
	void stop() noexcept;

	/**
	 * @brief Sends a packet to its client, wherever that client is. Call flush on the sender
	 *        afterwards.
	 * @param packet IP packet. Consumed.
	 * @return false when it was dropped: no such client, or the handover failed.
	 */
	bool route(BufferPtr packet) noexcept;

	/**
	 * @brief Sends a packet that another worker handed over. It isn't handed on again.
	 * @param packet IP packet.
	 * @return false when it was dropped.
	 */
	bool deliver_handover(std::span<const std::uint8_t> packet) noexcept;

	/** @brief Sends what route() queued. */
	void flush() noexcept;

	/** @return The VPN's subnets. */
	[[nodiscard]] const VpnNetwork& network() const noexcept;

	/** @return Packets dropped because no session or buffer was there. */
	[[nodiscard]] std::uint64_t dropped() const noexcept;

private:
	void read_burst() noexcept;
	void read_burst_offload() noexcept;
	/**
	 * @brief Routes the segments of a super-packet read into super_.
	 * @return How many segments it had, routed or dropped; 1 when it isn't one.
	 */
	std::size_t route_segments(const offload::VnetHeader& header, std::size_t size) noexcept;

	std::uint8_t worker_;
	VpnNetwork network_;
	const SlotOwners& owners_;
	SessionTable& sessions_;
	BufferPool& pool_;
	ServerSender& sender_;
	Handover handover_;
	FatalHandler on_fatal_;
	int tun_fd_ = -1;
	loop::HandlePtr<uv_poll_t> poll_;
	std::uint64_t dropped_ = 0;
	std::vector<std::uint8_t> super_; // with offloads: a read too big for a pool buffer
	offload::GsoSplitter splitter_;
};

} // namespace vpn::server

#endif // VPN_SERVER_TUN_ROUTER_HPP
