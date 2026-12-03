/**
 * @file keys.hpp
 * @brief The UDP keys of one session, their counters and their rekeys (SRD/docs/02-protocol.md
 *        §4.5, §5, §7).
 *
 * Two generations of keys can be installed: the current one and the previous one. After a rekey,
 * the first valid packet under the new key confirms it:
 * - Until then, the server still sends with the old key. The client switches at once.
 * - KEY_GRACE later, both sides drop the old key.
 */
#ifndef VPN_KEYS_HPP
#define VPN_KEYS_HPP

#include "vpn/crypto.hpp"
#include "vpn/error.hpp"
#include "vpn/replay.hpp"

#include <cstdint>
#include <memory>
#include <optional>

namespace vpn
{

/** Which side of the session this is. It decides which key sends and which key receives. */
enum class Role
{
	client,
	server
};

/** What is needed to seal one packet. */
struct SendKey
{
	crypto::Aead* aead = nullptr; /**< Valid until the next call that changes the keys. */
	std::uint8_t key_id = 0;
	std::uint64_t counter = 0;
};

/**
 * Keys of one session. Not thread-safe. now_ms is a monotonic clock in milliseconds. It can't be
 * copied or moved, because using the same keys in two objects would repeat nonces.
 */
class SessionKeys
{
public:
	/**
	 * @brief Creates an object without keys.
	 * @param role Which side of the session this is.
	 */
	explicit SessionKeys(Role role) noexcept;

	SessionKeys(const SessionKeys&) = delete;
	SessionKeys& operator=(const SessionKeys&) = delete;

	/**
	 * @brief Installs the first keys (key_id 0). Call it once per TLS connection: the exporter
	 *        always returns the same secret, so a second object for it would repeat nonces.
	 * @param exporter_secret TLS exporter output for LABEL_EXPORTER.
	 * @return Err::ok, Err::invalid when keys were already installed, or Err::crypto.
	 */
	Err install_initial(const crypto::SecretKey& exporter_secret);

	/**
	 * @brief Installs the next generation of keys. Nothing changes after a failure.
	 * @param shared X25519 shared secret of the rekey.
	 * @param new_key_id Must be key_id() + 1 (mod 256).
	 * @return Err::ok; Err::invalid without initial keys or for a wrong new_key_id; Err::busy on a
	 *         server that still waits for the previous switch; Err::crypto.
	 */
	Err rekey(const crypto::SecretKey& shared, std::uint8_t new_key_id);

	/**
	 * @brief Reserves the next send counter. The counter is used up even if the packet isn't sent.
	 * @param out Receives the key, key_id and counter for one packet.
	 * @return Err::ok, Err::invalid without keys, or Err::closed at COUNTER_HARD_LIMIT: the session
	 *         must reconnect.
	 */
	Err next_send(SendKey& out) noexcept;

	/**
	 * @brief Finds the key for a received packet and checks the replay window.
	 * @param key_id From the packet header.
	 * @param counter From the packet header.
	 * @param now_ms Current time.
	 * @return The key, or nullptr for an unknown key_id or a replayed or too old counter.
	 */
	[[nodiscard]] crypto::Aead* receive_key(std::uint8_t key_id, std::uint64_t counter,
	                                        std::uint64_t now_ms) noexcept;

	/**
	 * @brief Records a packet in the replay window and confirms a new key. Call it only after the
	 *        packet was authenticated with the key from receive_key().
	 * @param key_id From the packet header.
	 * @param counter From the packet header.
	 * @param now_ms Current time.
	 */
	void packet_authenticated(std::uint8_t key_id, std::uint64_t counter,
	                          std::uint64_t now_ms) noexcept;

	/**
	 * @brief Wipes the old key when its KEY_GRACE is over. Receiving does this too, so a periodic
	 *        call is only needed for sessions without traffic.
	 * @param now_ms Current time.
	 */
	void expire(std::uint64_t now_ms) noexcept;

	/** @return key_id of the newest keys, 0 when there are none. */
	[[nodiscard]] std::uint8_t key_id() const noexcept;

	/**
	 * @brief Tells whether a new key still waits for its first valid packet. Meanwhile the client
	 *        repeats its UDP_PROBE, and the server sends with the old key.
	 * @return true from rekey() until that packet.
	 */
	[[nodiscard]] bool rekey_unconfirmed() const noexcept;

	/**
	 * @brief Tells whether the newest keys have been used so much that the client must rekey.
	 * @return true when their sent or highest received counter reached REKEY_COUNTER_THRESHOLD.
	 */
	[[nodiscard]] bool needs_rekey() const noexcept;

#ifdef VPN_TEST_MODE
	/** @brief Tests only: sets the counter of the next sent packet. Keys must be installed. */
	void set_send_counter_for_test(std::uint64_t counter) noexcept;
#endif

private:
	/** One generation of keys. */
	struct Generation
	{
		std::uint8_t key_id = 0;
		crypto::SecretKey c2s; // kept for the salt of the next rekey
		crypto::SecretKey s2c;
		std::unique_ptr<crypto::Aead> send;
		std::unique_ptr<crypto::Aead> receive;
		std::uint64_t send_counter = 0;
		ReplayWindow window;
	};

	[[nodiscard]] std::unique_ptr<Generation> derive(const crypto::SecretKey& prk,
	                                                 std::uint8_t key_id) const;
	[[nodiscard]] Generation* find(std::uint8_t key_id) const noexcept;
	[[nodiscard]] Generation* sending() const noexcept;

	Role role_;
	std::unique_ptr<Generation> current_;
	std::unique_ptr<Generation> previous_;
	std::optional<std::uint64_t> previous_expires_ms_; // set when the current keys are confirmed
};

} // namespace vpn

#endif // VPN_KEYS_HPP
