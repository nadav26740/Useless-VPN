/**
 * @file address_pool.hpp
 * @brief Gives clients their tunnel addresses (SRD/docs/09-server-architecture.md §4).
 *
 * The pool works with slots. client_ip() and client_ip6() turn a slot into addresses.
 */
#ifndef VPN_SERVER_ADDRESS_POOL_HPP
#define VPN_SERVER_ADDRESS_POOL_HPP

#include "vpn/crypto.hpp"
#include "vpn/server/authorized_client.hpp"
#include "vpn/server/slots.hpp"
#include "vpn/tun_config.hpp"

#include <array>
#include <cstdint>
#include <optional>
#include <span>

namespace vpn::server
{

/**
 * @brief Builds a client's IPv4 address.
 * @param subnet Any address in the /24 subnet.
 * @param slot Slot.
 * @return The subnet with the slot as its last octet.
 */
[[nodiscard]] TunConfig::Ip4 client_ip(TunConfig::Ip4 subnet, std::uint8_t slot) noexcept;

/**
 * @brief Builds a client's IPv6 address, e.g. fd00:8::17 for slot 23.
 * @param subnet6 The /64 subnet. Its host part must be zero.
 * @param slot Slot.
 * @return The address with prefix length 64.
 */
[[nodiscard]] TunIp6 client_ip6(const std::array<std::uint8_t, 16>& subnet6,
                                std::uint8_t slot) noexcept;

/** The slots of all clients. Not thread-safe. now_ms is a monotonic clock in milliseconds. */
class AddressPool
{
public:
	/**
	 * @brief Creates a pool with every client slot free.
	 * @param lease_ms How long a released slot stays reserved for its last key.
	 */
	explicit AddressPool(std::uint64_t lease_ms) noexcept;

	/**
	 * @brief Replaces the pinned addresses. Slots in use don't change.
	 * @param clients All authorized clients.
	 */
	void set_pins(std::span<const AuthorizedClient> clients) noexcept;

	/**
	 * @brief Takes a slot: the key's pinned one, else its leased one, else the lowest that is free,
	 *        not pinned and not leased.
	 * @param key Client's key.
	 * @param now_ms Current time.
	 * @return The slot, or nullopt when none is left.
	 */
	[[nodiscard]] std::optional<std::uint8_t> claim(const crypto::PublicKey& key,
	                                                std::uint64_t now_ms) noexcept;

	/**
	 * @brief Gives a slot back and leases it to its last key. Does nothing when it isn't in use.
	 * @param slot Slot.
	 * @param now_ms Current time.
	 */
	void release(std::uint8_t slot, std::uint64_t now_ms) noexcept;

private:
	struct Entry
	{
		bool used = false;
		crypto::PublicKey holder{}; /**< The current key, or the last one while leased. */
		std::uint64_t lease_end_ms = 0;
		std::optional<crypto::PublicKey> pinned_to;
	};

	template <class Condition>
	[[nodiscard]] std::optional<std::uint8_t> take(const crypto::PublicKey& key,
	                                               Condition condition) noexcept;

	std::uint64_t lease_ms_;
	std::array<Entry, SLOT_COUNT> entries_;
};

} // namespace vpn::server

#endif // VPN_SERVER_ADDRESS_POOL_HPP
