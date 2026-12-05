/**
 * @file backoff.hpp
 * @brief Reconnect delays (decision C1, SRD/docs/02-protocol.md §10).
 *
 * The ceiling starts at BACKOFF_INITIAL_MS and doubles after each delay, up to BACKOFF_MAX_MS. Each
 * delay is a random 50–100% of the ceiling, so many clients don't reconnect at the same moment.
 */
#ifndef VPN_CLIENT_BACKOFF_HPP
#define VPN_CLIENT_BACKOFF_HPP

#include <cstdint>
#include <functional>

namespace vpn::client
{

/** Returns a uniformly random 32-bit number. */
using RandomSource = std::function<std::uint32_t()>;

/**
 * @brief The default RandomSource, from OpenSSL.
 * @return A random number, or 0xFFFFFFFF when OpenSSL fails, which gives the longest delay.
 */
std::uint32_t random_u32() noexcept;

/** Reconnect delays. Runs on the main thread. */
class BackoffPolicy
{
public:
	/** @param random Source of randomness. Tests pass a fixed one. */
	explicit BackoffPolicy(RandomSource random = random_u32);

	/**
	 * @brief Gives the next delay and doubles the ceiling.
	 * @return Milliseconds, from half the ceiling up to the ceiling.
	 */
	std::uint64_t next_delay_ms();

	/** @brief Starts again from BACKOFF_INITIAL_MS, after a session reached RUNNING. */
	void reset() noexcept;

	/** @return The ceiling of the next delay. */
	[[nodiscard]] std::uint64_t ceiling_ms() const noexcept;

private:
	RandomSource random_;
	std::uint64_t ceiling_ms_;
};

} // namespace vpn::client

#endif // VPN_CLIENT_BACKOFF_HPP
