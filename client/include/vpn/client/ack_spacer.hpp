/**
 * @file ack_spacer.hpp
 * @brief Spreads TCP acknowledgements over time (SRD/docs/03-client-architecture.md §3).
 *
 * A download makes the client send many small acknowledgements, often a dozen or more at once. Some
 * Wi-Fi links stop for about 0.1 s after such a group. Here they wait in one queue for all
 * connections and leave in small groups. Everything else is sent at once.
 */
#ifndef VPN_CLIENT_ACK_SPACER_HPP
#define VPN_CLIENT_ACK_SPACER_HPP

#include "vpn/buffer.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <utility>

namespace vpn::client
{

/** What the spacer needs to know about an acknowledgement. */
struct AckInfo
{
	/** IP version, addresses and ports. The addresses of IPv4 fill only the first bytes. */
	std::array<std::uint8_t, 37> flow{};
	std::uint32_t number = 0; /**< The acknowledgement number. */
	std::uint8_t flags = 0;   /**< The TCP flags. */
	bool plain = false;       /**< Has no options but a timestamp and padding, so no SACK. */
};

/**
 * @brief Reads a TCP acknowledgement that carries nothing else.
 * @param packet IP packet from the TUN device.
 * @return Its details, or nullopt for anything else: data, SYN, FIN, RST or URG, a fragment, IPv6
 *         with extension headers, another protocol, or a malformed packet.
 */
[[nodiscard]] std::optional<AckInfo> parse_ack(std::span<const std::uint8_t> packet) noexcept;

/** The queue. The caller gives the time, so nothing here reads a clock. Not thread-safe. */
class AckSpacer
{
public:
	/** Acknowledgements that leave together. */
	static constexpr std::size_t GROUP = 2;
	/** Time between two groups. */
	static constexpr std::uint64_t INTERVAL_NS = 400'000;
	/** From this many on, a newer acknowledgement replaces an older one that it makes useless. */
	static constexpr std::size_t REPLACE_FROM = 8;
	/** Most that wait. Each holds a pool buffer. */
	static constexpr std::size_t CAPACITY = 128;

	/**
	 * @brief Takes an acknowledgement.
	 * @param packet The packet. Consumed.
	 * @param info What parse_ack() said about it.
	 * @return nullptr, or the oldest one when the queue was full: send that now.
	 */
	[[nodiscard]] BufferPtr push(BufferPtr packet, const AckInfo& info) noexcept;

	/**
	 * @brief Takes out the next group if its time has come. After a late call it is up to twice as
	 *        big, never more.
	 * @param now_ns Monotonic time.
	 * @param send Called as send(BufferPtr). It must not throw or use the spacer.
	 */
	template <class Send>
	void release(std::uint64_t now_ns, Send&& send) noexcept
	{
		if (0 == count_ || now_ns - released_ns_ < INTERVAL_NS)
		{
			return;
		}
		// An idle queue saves up nothing: that would only make a bigger group.
		const bool late = waiting_ && 2 * INTERVAL_NS <= now_ns - released_ns_;

		for (std::size_t left = late ? 2 * GROUP : GROUP; 0 != left && 0 != count_; --left)
		{
			send(pop());
		}
		released_ns_ = now_ns;
		waiting_ = 0 != count_;
	}

	/**
	 * @param now_ns Monotonic time.
	 * @return Nanoseconds until release() has something to do, at least 1. 0 when nothing waits.
	 */
	[[nodiscard]] std::uint64_t wait_ns(std::uint64_t now_ns) const noexcept;

	/** @return Acknowledgements waiting. */
	[[nodiscard]] std::size_t queued() const noexcept;

	/** @return Acknowledgements that a newer one replaced. They were never sent. */
	[[nodiscard]] std::uint64_t replaced() const noexcept;

private:
	struct Entry
	{
		BufferPtr packet;
		AckInfo info;
	};

	[[nodiscard]] BufferPtr pop() noexcept;

	std::array<Entry, CAPACITY> ring_;
	std::size_t head_ = 0;
	std::size_t count_ = 0;
	std::uint64_t released_ns_ = 0;
	std::uint64_t replaced_ = 0;
	bool waiting_ = false; // some were left after the last group
};

} // namespace vpn::client

#endif // VPN_CLIENT_ACK_SPACER_HPP
