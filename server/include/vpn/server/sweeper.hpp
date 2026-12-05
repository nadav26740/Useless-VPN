/**
 * @file sweeper.hpp
 * @brief A worker's timeouts: handshakes that take too long, sessions that went quiet, and old
 *        receive keys after their grace (SRD/docs/02-protocol.md §7, §8, §10).
 */
#ifndef VPN_SERVER_SWEEPER_HPP
#define VPN_SERVER_SWEEPER_HPP

#include "vpn/loop/uv.hpp"
#include "vpn/server/server_session.hpp"

#include <cstdint>

namespace vpn::server
{

/** Checks every session once a second. Runs on its worker's thread. */
class Sweeper
{
public:
	static constexpr std::uint64_t INTERVAL_MS = 1000;

	/**
	 * @param loop The worker's loop. Must outlive the sweeper.
	 * @param sessions The worker's sessions. Must outlive the sweeper.
	 */
	Sweeper(loop::EventLoop& loop, SessionSet& sessions);

	/** @brief Starts the checks. */
	void start() noexcept;

	/** @brief Stops the checks. */
	void stop() noexcept;

	/**
	 * @brief Checks every session now:
	 *        - a handshake older than HANDSHAKE_TIMEOUT ends without a word
	 *        - a session with nothing valid for SERVER_IDLE gets a best-effort `CLOSE TIMEOUT`
	 *        - receive keys past their grace are dropped
	 * @param now_ms The worker loop's time.
	 */
	void sweep(std::uint64_t now_ms);

private:
	SessionSet& sessions_;
	loop::Timer timer_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SWEEPER_HPP
