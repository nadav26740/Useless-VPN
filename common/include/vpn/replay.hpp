/**
 * @file replay.hpp
 * @brief Sliding window that detects replayed packets (SRD/docs/02-protocol.md §5).
 */
#ifndef VPN_REPLAY_HPP
#define VPN_REPLAY_HPP

#include "vpn/protocol.hpp"

#include <bitset>
#include <cstdint>

namespace vpn
{

/** Remembers which of the last REPLAY_WINDOW counters of one key were seen. */
class ReplayWindow
{
public:
	/**
	 * @brief Tells whether a packet may be accepted. Changes nothing.
	 * @param counter Packet counter.
	 * @return false when the counter was already seen or is older than the window.
	 */
	[[nodiscard]] bool check(std::uint64_t counter) const noexcept;

	/**
	 * @brief Marks a counter as seen. Counters older than the window are ignored.
	 * @param counter Counter of a packet that passed check() and then proved to be authentic.
	 */
	void update(std::uint64_t counter) noexcept;

	/** @return The highest counter seen, 0 when there is none. */
	[[nodiscard]] std::uint64_t highest() const noexcept
	{
		return highest_;
	}

private:
	std::bitset<proto::REPLAY_WINDOW> seen_; // indexed by counter % REPLAY_WINDOW
	std::uint64_t highest_ = 0;
};

} // namespace vpn

#endif // VPN_REPLAY_HPP
