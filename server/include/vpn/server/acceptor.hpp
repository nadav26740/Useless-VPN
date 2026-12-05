/**
 * @file acceptor.hpp
 * @brief A worker's TCP listener (SRD/docs/09-server-architecture.md §3, §8).
 *
 * A new connection is closed before TLS when max_clients, handshakes_in_progress or the rate
 * limiter refuses it: the client retries later. The acceptor calls accept4() itself from a
 * uv_poll, so it can stop watching the socket for PAUSE_MS when the process runs out of file
 * descriptors.
 */
#ifndef VPN_SERVER_ACCEPTOR_HPP
#define VPN_SERVER_ACCEPTOR_HPP

#include "vpn/error.hpp"
#include "vpn/loop/uv.hpp"
#include "vpn/server/server_session.hpp"

#include <cstdint>

namespace vpn::server
{

/** Accepts connections for one worker. Runs on its thread. */
class Acceptor
{
public:
	/** After EMFILE or ENFILE, accepting waits this long. */
	static constexpr std::uint64_t PAUSE_MS = 1000;

	/** @param sessions The worker's sessions. Must outlive the acceptor. */
	explicit Acceptor(SessionSet& sessions);

	Acceptor(const Acceptor&) = delete;
	Acceptor& operator=(const Acceptor&) = delete;

	/**
	 * @brief Starts accepting on a listening socket.
	 * @param listen_fd The worker's listening IPv4 TCP socket, non-blocking. The caller keeps
	 *        owning it, and it must stay open while the acceptor exists.
	 * @return Err::ok, Err::invalid when already started, or Err::io when libuv fails.
	 */
	Err start(int listen_fd);

	/** @brief Stops accepting. Pending connections stay in the kernel's queue. */
	void stop() noexcept;

	/** @return Connections closed before TLS because a limit refused them. */
	[[nodiscard]] std::uint64_t refused() const noexcept;

	/** @return Whether accepting is paused after running out of file descriptors. */
	[[nodiscard]] bool paused() const noexcept;

private:
	void on_readable() noexcept;
	void take(int fd, const sockaddr_in& peer) noexcept;
	void watch() noexcept;

	SessionSet& sessions_;
	int listen_fd_ = -1;
	loop::HandlePtr<uv_poll_t> poll_;
	loop::Timer pause_;
	std::uint64_t refused_ = 0;
	bool paused_ = false;
	bool stopped_ = true;
};

} // namespace vpn::server

#endif // VPN_SERVER_ACCEPTOR_HPP
