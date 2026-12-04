/**
 * @file slots.hpp
 * @brief Slots, session_ids, and which worker owns each slot (SRD/docs/09-server-architecture.md §1).
 *
 * A slot is the last octet of a client's tunnel IPv4. session_id = random u16, worker u8, slot u8.
 */
#ifndef VPN_SERVER_SLOTS_HPP
#define VPN_SERVER_SLOTS_HPP

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>

namespace vpn::server
{

inline constexpr std::size_t SLOT_COUNT = 256;
inline constexpr std::uint8_t SERVER_SLOT = 1;  /**< The server's own address. */
inline constexpr std::uint8_t FIRST_SLOT = 2;   /**< First client address. */
inline constexpr std::uint8_t LAST_SLOT = 254;  /**< Last client address. */
inline constexpr std::uint8_t NO_WORKER = 0xFF; /**< Larger than any worker index. */

/**
 * @brief Builds a session_id.
 * @param random Random bits, so that an old session_id of this slot isn't valid again.
 * @param worker Index of the owning worker. The UDP filter reads it from the packet.
 * @param slot Slot of the session.
 * @return The session_id.
 */
[[nodiscard]] constexpr std::uint32_t make_session_id(std::uint16_t random, std::uint8_t worker,
                                                      std::uint8_t slot) noexcept
{
	return (std::uint32_t{ random } << 16) | (std::uint32_t{ worker } << 8) | slot;
}

/**
 * @brief Finds the slot in a session_id.
 * @param session_id Any value.
 * @return Its last byte.
 */
[[nodiscard]] constexpr std::uint8_t slot_of(std::uint32_t session_id) noexcept
{
	return static_cast<std::uint8_t>(session_id & 0xFFU);
}

/** The worker that owns each slot. SessionRegistry writes it, and every worker reads it. */
class SlotOwners
{
public:
	/** @brief Creates the map without owners. */
	SlotOwners() noexcept
	{
		for (std::atomic<std::uint8_t>& owner : owners_)
		{
			owner.store(NO_WORKER, std::memory_order_relaxed);
		}
	}

	/**
	 * @brief Finds a slot's owner. Call from any thread.
	 * @param slot Slot.
	 * @return Worker index, or NO_WORKER.
	 */
	[[nodiscard]] std::uint8_t get(std::uint8_t slot) const noexcept
	{
		return owners_[slot].load(std::memory_order_acquire);
	}

	/**
	 * @brief Changes a slot's owner. Only SessionRegistry calls it, under its mutex.
	 * @param slot Slot.
	 * @param worker Worker index, or NO_WORKER.
	 */
	void set(std::uint8_t slot, std::uint8_t worker) noexcept
	{
		owners_[slot].store(worker, std::memory_order_release);
	}

private:
	std::array<std::atomic<std::uint8_t>, SLOT_COUNT> owners_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SLOTS_HPP
