/**
 * @file session_registry.hpp
 * @brief Which client has which slot, on which worker (SRD/docs/09-server-architecture.md §1, §3).
 */
#ifndef VPN_SERVER_SESSION_REGISTRY_HPP
#define VPN_SERVER_SESSION_REGISTRY_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/server/address_pool.hpp"
#include "vpn/server/authorized_client.hpp"
#include "vpn/server/rate_limiter.hpp"
#include "vpn/server/slots.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <netinet/in.h>
#include <optional>
#include <span>

namespace vpn::server
{

/** The [server] and [limits] settings that the registry enforces. */
struct RegistryLimits
{
	std::size_t max_clients = 250;
	std::size_t handshakes_in_progress = 16;
	std::uint32_t handshakes_per_ip = 5;
	std::uint64_t lease_ms = 300000;
};

/** Where a session lives. */
struct SessionPlace
{
	std::uint8_t worker = NO_WORKER;
	std::uint8_t slot = 0;
	std::uint64_t generation = 0; /**< Tells a session from an earlier one in the same slot. */

	bool operator==(const SessionPlace&) const = default;
};

/** Result of SessionRegistry::claim(). */
struct Claim
{
	SessionPlace place;
	std::uint32_t session_id = 0;
	/** The same key's old session, which its worker must end now. */
	std::optional<SessionPlace> replaced;
};

/**
 * Shared by all workers and main. Every function is thread-safe. now_ms is a monotonic clock in
 * milliseconds, the same for every thread.
 */
class SessionRegistry
{
	struct HandshakeEnder
	{
		void operator()(SessionRegistry* registry) const noexcept;
	};

public:
	/** Counts as one handshake in progress until it's destroyed. The registry must outlive it. */
	using HandshakeTicket = std::unique_ptr<SessionRegistry, HandshakeEnder>;

	/**
	 * @brief Creates a registry without sessions.
	 * @param limits Limits.
	 */
	explicit SessionRegistry(const RegistryLimits& limits);

	SessionRegistry(const SessionRegistry&) = delete;
	SessionRegistry& operator=(const SessionRegistry&) = delete;

	/**
	 * @brief Asks whether a new TCP connection may start its TLS handshake.
	 * @param address Source address.
	 * @param now_ms Current time.
	 * @return A ticket to keep during the handshake, or nullptr when a limit is reached.
	 */
	[[nodiscard]] HandshakeTicket begin_handshake(in_addr address, std::uint64_t now_ms);

	/**
	 * @brief Gives an authorized client a slot. If its key has a session already, the new one takes
	 *        over that slot at once.
	 * @param key Client's key.
	 * @param worker Worker of the new session.
	 * @param now_ms Current time.
	 * @param out Receives the result. Unchanged on failure.
	 * @return Err::ok, Err::busy when no address is left or max_clients is reached, or Err::crypto.
	 */
	Err claim(const crypto::PublicKey& key, std::uint8_t worker, std::uint64_t now_ms, Claim& out);

	/**
	 * @brief Ends a session and leases its address to its key. Does nothing for a replaced session.
	 * @param slot Slot of the session.
	 * @param generation Generation of the session.
	 * @param now_ms Current time.
	 */
	void release(std::uint8_t slot, std::uint64_t generation, std::uint64_t now_ms);

	/**
	 * @brief Finds a client's session.
	 * @param key Client's key.
	 * @return Its place, or nullopt when the client isn't connected.
	 */
	[[nodiscard]] std::optional<SessionPlace> find(const crypto::PublicKey& key) const;

	/**
	 * @brief Replaces the pinned addresses.
	 * @param clients All authorized clients.
	 */
	void set_pins(std::span<const AuthorizedClient> clients);

	/** @return Number of sessions. */
	[[nodiscard]] std::size_t session_count() const;

	/** @return Number of handshakes in progress. */
	[[nodiscard]] std::size_t handshake_count() const;

	/** @return The owner of each slot. The data path reads it without the mutex. */
	[[nodiscard]] const SlotOwners& owners() const noexcept;

private:
	const RegistryLimits limits_;
	mutable std::mutex mutex_;
	AddressPool pool_;
	RateLimiter rate_limiter_;
	std::map<crypto::PublicKey, SessionPlace> sessions_;
	std::size_t handshakes_ = 0;
	std::uint64_t next_generation_ = 1;
	SlotOwners owners_;
};

} // namespace vpn::server

#endif // VPN_SERVER_SESSION_REGISTRY_HPP
