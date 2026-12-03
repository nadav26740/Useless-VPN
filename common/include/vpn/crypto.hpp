/**
 * @file crypto.hpp
 * @brief The cryptographic primitives of SRD/docs/02-protocol.md §1, on top of OpenSSL.
 *
 * On failure, every function leaves its secret outputs zeroed.
 */
#ifndef VPN_CRYPTO_HPP
#define VPN_CRYPTO_HPP

#include "vpn/error.hpp"
#include "vpn/openssl_ptr.hpp"
#include "vpn/secret.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>

namespace vpn::crypto
{

inline constexpr std::size_t KEY_SIZE = 32;
inline constexpr std::size_t HASH_SIZE = 32;
inline constexpr std::size_t NONCE_SIZE = 12;
inline constexpr std::size_t TAG_SIZE = 16;
inline constexpr std::size_t HKDF_MAX_OUT = 255 * HASH_SIZE;

using ByteView = std::span<const std::uint8_t>;
using SecretKey = SecretBytes<KEY_SIZE>;
using PublicKey = std::array<std::uint8_t, KEY_SIZE>;
using Hash = std::array<std::uint8_t, HASH_SIZE>;
using Nonce = std::array<std::uint8_t, NONCE_SIZE>;

/**
 * @brief Fills a buffer with cryptographically secure random bytes.
 * @param out Buffer.
 * @return Err::ok, or Err::crypto when the system has no randomness.
 */
Err random_bytes(std::span<std::uint8_t> out) noexcept;

/**
 * @brief SHA-256.
 * @param in Input.
 * @param out Receives the hash.
 * @return Err::ok or Err::crypto.
 */
Err sha256(ByteView in, Hash& out) noexcept;

/**
 * @brief HKDF-Extract with HMAC-SHA256 (RFC 5869 §2.2).
 * @param salt Salt. Empty means 32 zero bytes.
 * @param ikm Input keying material.
 * @param prk Receives the pseudo-random key.
 * @return Err::ok or Err::crypto.
 */
Err hkdf_extract(ByteView salt, ByteView ikm, SecretKey& prk) noexcept;

/**
 * @brief HKDF-Expand with HMAC-SHA256 (RFC 5869 §2.3).
 * @param prk Pseudo-random key.
 * @param info Context info, may be empty.
 * @param out Receives 1 to HKDF_MAX_OUT bytes.
 * @return Err::ok, Err::invalid for a bad output length, or Err::crypto.
 */
Err hkdf_expand(const SecretKey& prk, ByteView info, std::span<std::uint8_t> out);

/**
 * @brief Creates a fresh X25519 key pair.
 * @param secret Receives the secret key.
 * @param pub Receives the public key.
 * @return Err::ok or Err::crypto.
 */
Err x25519_keypair(SecretKey& secret, PublicKey& pub) noexcept;

/**
 * @brief X25519 shared secret.
 * @param secret Own secret key.
 * @param peer The other side's public key.
 * @param shared Receives the shared secret.
 * @return Err::ok, or Err::crypto, also when the result would be all zeros (a malicious key).
 */
Err x25519_shared(const SecretKey& secret, const PublicKey& peer, SecretKey& shared) noexcept;

/**
 * @brief Ed25519 public key of a 32-byte seed.
 * @param seed Seed.
 * @param pub Receives the public key.
 * @return Err::ok or Err::crypto.
 */
Err ed25519_public(const SecretKey& seed, PublicKey& pub) noexcept;

/**
 * AES-256-GCM with one fixed key. It keeps the expanded key, so each packet only sets its nonce.
 * Not thread-safe. Never seal two packets with the same nonce: that breaks the encryption.
 */
class Aead
{
	/** Only create() can make one of these, so only create() can call the constructor. */
	struct Token
	{
		explicit Token() = default;
	};

public:
	/** @brief For create() only. @param token Proof that create() is the caller. */
	explicit Aead(Token token) noexcept;

	/**
	 * @brief Creates a cipher for a key.
	 * @param key Key, copied into the cipher.
	 * @return The cipher, or nullptr when OpenSSL fails.
	 */
	static std::unique_ptr<Aead> create(const SecretKey& key);

	/**
	 * @brief Encrypts in place.
	 * @param buffer Plaintext followed by TAG_SIZE bytes of room, which receive the tag.
	 * @param aad Authenticated but not encrypted data.
	 * @param nonce Unique for this key.
	 * @return Err::ok, Err::invalid when the buffer is too short or too long, or Err::crypto. After
	 *         Err::crypto the buffer is wiped.
	 */
	Err seal(std::span<std::uint8_t> buffer, ByteView aad, const Nonce& nonce) noexcept;

	/**
	 * @brief Checks and decrypts in place. The plaintext is buffer without its last TAG_SIZE bytes.
	 * @param buffer Ciphertext followed by its tag.
	 * @param aad The data given to seal().
	 * @param nonce The nonce given to seal().
	 * @return Err::ok, Err::invalid when the buffer is too short or too long, or Err::crypto when
	 *         the packet isn't authentic. After Err::crypto the buffer is wiped.
	 */
	Err open(std::span<std::uint8_t> buffer, ByteView aad, const Nonce& nonce) noexcept;

private:
	ossl::CipherCtxPtr seal_ctx_;
	ossl::CipherCtxPtr open_ctx_;
};

} // namespace vpn::crypto

#endif // VPN_CRYPTO_HPP
