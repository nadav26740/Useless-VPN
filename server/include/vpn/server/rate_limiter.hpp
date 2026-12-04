/**
 * @file rate_limiter.hpp
 * @brief Limits how many handshakes one source address can start
 *        (SRD/docs/09-server-architecture.md §3).
 */
#ifndef VPN_SERVER_RATE_LIMITER_HPP
#define VPN_SERVER_RATE_LIMITER_HPP

#include <cstddef>
#include <cstdint>
#include <netinet/in.h>
#include <unordered_map>
#include <vector>

namespace vpn::server
{

/** Counts handshakes in a sliding window of HANDSHAKE_RATE_WINDOW_S. Not thread-safe. */
class RateLimiter
{
public:
	/**
	 * @brief Creates a limiter.
	 * @param limit Handshakes that one address may start per window.
	 */
	explicit RateLimiter(std::uint32_t limit) noexcept;

	/**
	 * @brief Asks whether an address may start a handshake, and counts it if so.
	 * @param address Source address.
	 * @param now_ms Monotonic time in milliseconds.
	 * @return false when the address has reached the limit. Refused attempts don't count.
	 */
	[[nodiscard]] bool allow(in_addr address, std::uint64_t now_ms);

	/** @return Number of addresses that are remembered. */
	[[nodiscard]] std::size_t size() const noexcept;

private:
	using Starts = std::vector<std::uint64_t>;

	void prune(std::uint64_t now_ms);

	std::uint32_t limit_;
	std::uint64_t next_prune_ms_ = 0;
	std::unordered_map<in_addr_t, Starts> starts_;
};

} // namespace vpn::server

#endif // VPN_SERVER_RATE_LIMITER_HPP
