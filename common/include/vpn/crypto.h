/**
 * @file crypto.h
 * @brief ICrypto interface, the libsodium implementation (SodiumCrypto) and HKDF-SHA256 (prefix
 *        CRYPTO_). Algorithms: SRD/docs/02-protocol.md §1.
 *
 * Every buffer argument has the fixed size given by the CRYPTO_*_SIZE macros unless a length is
 * passed. AEAD functions accept in == out (in-place operation).
 */
#ifndef VPN_CRYPTO_H
#define VPN_CRYPTO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CRYPTO_KEY_SIZE 32         /**< AEAD key, X25519 keys, shared secret. */
#define CRYPTO_KX_PUB_SIZE 32      /**< X25519 public key. */
#define CRYPTO_KX_SECRET_SIZE 32   /**< X25519 secret key. */
#define CRYPTO_SIGN_PUB_SIZE 32    /**< Ed25519 public key. */
#define CRYPTO_SIGN_SECRET_SIZE 64 /**< Ed25519 secret key (libsodium format: seed || pub). */
#define CRYPTO_SIGN_SEED_SIZE 32   /**< Ed25519 seed. */
#define CRYPTO_SIG_SIZE 64         /**< Ed25519 signature. */
#define CRYPTO_HASH_SIZE 32        /**< SHA-256 output, HKDF PRK. */
#define CRYPTO_NONCE_SIZE 12       /**< ChaCha20-Poly1305-IETF nonce. */
#define CRYPTO_TAG_SIZE 16         /**< Poly1305 tag. */
#define CRYPTO_HKDF_MAX_OUT (255 * CRYPTO_HASH_SIZE)

typedef struct
{
	/** Fresh X25519 pair: random secret, pub = base * secret. Returns VPN_OK or VPN_ECRYPTO. */
	int (*kx_keypair)(void* self, uint8_t* pub, uint8_t* secret);
	/** shared = X25519(my_secret, peer_pub). An all-zero result gives VPN_ECRYPTO. */
	int (*kx_shared)(void* self, uint8_t* shared, const uint8_t* my_secret, const uint8_t* peer_pub);
	/** Ed25519 key pair from a 32-byte seed. Returns VPN_OK or VPN_ECRYPTO. */
	int (*sign_seed_keypair)(void* self, uint8_t* pub, uint8_t* secret, const uint8_t* seed);
	/** Detached Ed25519 signature over msg. Returns VPN_OK or VPN_ECRYPTO. */
	int (*sign)(void* self, uint8_t* sig, const uint8_t* msg, size_t msg_len, const uint8_t* secret);
	/** Verifies a detached Ed25519 signature. Returns true only for a valid signature. */
	bool (*verify)(void* self, const uint8_t* sig, const uint8_t* msg, size_t msg_len,
	               const uint8_t* pub);
	/** SHA-256 of in. Returns VPN_OK. */
	int (*sha256)(void* self, uint8_t* out, const uint8_t* in, size_t in_len);
	/** HKDF-Extract (RFC 5869). salt may be NULL/0 (means HashLen zero bytes). */
	int (*hkdf_extract)(void* self, uint8_t* prk, const uint8_t* salt, size_t salt_len,
	                    const uint8_t* ikm, size_t ikm_len);
	/** HKDF-Expand (RFC 5869). out_len <= CRYPTO_HKDF_MAX_OUT. */
	int (*hkdf_expand)(void* self, uint8_t* out, size_t out_len, const uint8_t* prk,
	                   const uint8_t* info, size_t info_len);
	/** out (in_len + TAG bytes) = AEAD seal of in. out may equal in. */
	int (*aead_seal)(void* self, uint8_t* out, const uint8_t* in, size_t in_len, const uint8_t* aad,
	                 size_t aad_len, const uint8_t* key, const uint8_t* nonce);
	/** out (in_len - TAG bytes) = AEAD open of in (ciphertext || tag). VPN_ECRYPTO on failure. */
	int (*aead_open)(void* self, uint8_t* out, const uint8_t* in, size_t in_len, const uint8_t* aad,
	                 size_t aad_len, const uint8_t* key, const uint8_t* nonce);
	/** Fills buf with cryptographically secure random bytes. */
	void (*random)(void* self, uint8_t* buf, size_t len);
	/** Wipes memory in a way the compiler can't optimise away. */
	void (*zeroize)(void* self, void* ptr, size_t len);
} i_crypto_vtbl_t;

/** ICrypto: an interface value (vtable + object). */
typedef struct
{
	const i_crypto_vtbl_t* vtbl;
	void* self;
} i_crypto_t;

/**
 * @brief Initialises libsodium. Call once at program start, before any other CRYPTO_ call.
 * @return VPN_OK, or VPN_ECRYPTO when sodium_init fails.
 */
int CRYPTO_Init(void);

/**
 * @brief Returns the libsodium implementation of ICrypto (SodiumCrypto). It is stateless and
 *        needs no destroy.
 * @return The interface value.
 */
i_crypto_t CRYPTO_CreateSodium(void);

/**
 * @brief HKDF-Extract with HMAC-SHA256 (RFC 5869 §2.2).
 * @param prk Output, CRYPTO_HASH_SIZE bytes.
 * @param salt Salt; NULL with salt_len 0 means HashLen zero bytes.
 * @param salt_len Salt length.
 * @param ikm Input keying material (may be NULL when ikm_len is 0).
 * @param ikm_len IKM length.
 * @return VPN_OK, or VPN_EINVAL for a NULL prk or a NULL pointer with a non-zero length.
 */
int CRYPTO_HkdfExtract(uint8_t* prk, const uint8_t* salt, size_t salt_len, const uint8_t* ikm,
                       size_t ikm_len);

/**
 * @brief HKDF-Expand with HMAC-SHA256 (RFC 5869 §2.3).
 * @param out Output, out_len bytes.
 * @param out_len Output length, 1..CRYPTO_HKDF_MAX_OUT.
 * @param prk Pseudo-random key, CRYPTO_HASH_SIZE bytes.
 * @param info Context info (may be NULL when info_len is 0).
 * @param info_len Info length.
 * @return VPN_OK, or VPN_EINVAL for bad arguments or out_len out of range.
 */
int CRYPTO_HkdfExpand(uint8_t* out, size_t out_len, const uint8_t* prk, const uint8_t* info,
                      size_t info_len);

/**
 * @brief Wipes memory with sodium_memzero.
 * @param ptr Memory (NULL is ignored).
 * @param len Length.
 */
void CRYPTO_Zeroize(void* ptr, size_t len);

#endif /* VPN_CRYPTO_H */
