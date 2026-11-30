#include "vpn/crypto.h"

#include "vpn/error.h"

#include <sodium.h>
#include <string.h>

/** @brief ICrypto.kx_keypair: random X25519 secret and its public key. */
static int CRYPTO_SodiumKxKeypair(void* self, uint8_t* pub, uint8_t* secret);
/** @brief ICrypto.kx_shared: X25519, rejecting the all-zero output. */
static int CRYPTO_SodiumKxShared(void* self, uint8_t* shared, const uint8_t* my_secret,
                                 const uint8_t* peer_pub);
/** @brief ICrypto.sign_seed_keypair: Ed25519 key pair from a seed. */
static int CRYPTO_SodiumSignSeedKeypair(void* self, uint8_t* pub, uint8_t* secret,
                                        const uint8_t* seed);
/** @brief ICrypto.sign: detached Ed25519 signature. */
static int CRYPTO_SodiumSign(void* self, uint8_t* sig, const uint8_t* msg, size_t msg_len,
                             const uint8_t* secret);
/** @brief ICrypto.verify: detached Ed25519 verification. */
static bool CRYPTO_SodiumVerify(void* self, const uint8_t* sig, const uint8_t* msg, size_t msg_len,
                                const uint8_t* pub);
/** @brief ICrypto.sha256. */
static int CRYPTO_SodiumSha256(void* self, uint8_t* out, const uint8_t* in, size_t in_len);
/** @brief ICrypto.hkdf_extract: forwards to CRYPTO_HkdfExtract. */
static int CRYPTO_SodiumHkdfExtract(void* self, uint8_t* prk, const uint8_t* salt, size_t salt_len,
                                    const uint8_t* ikm, size_t ikm_len);
/** @brief ICrypto.hkdf_expand: forwards to CRYPTO_HkdfExpand. */
static int CRYPTO_SodiumHkdfExpand(void* self, uint8_t* out, size_t out_len, const uint8_t* prk,
                                   const uint8_t* info, size_t info_len);
/** @brief ICrypto.aead_seal: ChaCha20-Poly1305-IETF encrypt, in place allowed. */
static int CRYPTO_SodiumAeadSeal(void* self, uint8_t* out, const uint8_t* in, size_t in_len,
                                 const uint8_t* aad, size_t aad_len, const uint8_t* key,
                                 const uint8_t* nonce);
/** @brief ICrypto.aead_open: ChaCha20-Poly1305-IETF decrypt and verify, in place allowed. */
static int CRYPTO_SodiumAeadOpen(void* self, uint8_t* out, const uint8_t* in, size_t in_len,
                                 const uint8_t* aad, size_t aad_len, const uint8_t* key,
                                 const uint8_t* nonce);
/** @brief ICrypto.random. */
static void CRYPTO_SodiumRandom(void* self, uint8_t* buf, size_t len);
/** @brief ICrypto.zeroize. */
static void CRYPTO_SodiumZeroize(void* self, void* ptr, size_t len);

static const i_crypto_vtbl_t CRYPTO_SODIUM_VTBL = {
	CRYPTO_SodiumKxKeypair,   CRYPTO_SodiumKxShared,    CRYPTO_SodiumSignSeedKeypair,
	CRYPTO_SodiumSign,        CRYPTO_SodiumVerify,      CRYPTO_SodiumSha256,
	CRYPTO_SodiumHkdfExtract, CRYPTO_SodiumHkdfExpand,  CRYPTO_SodiumAeadSeal,
	CRYPTO_SodiumAeadOpen,    CRYPTO_SodiumRandom,      CRYPTO_SodiumZeroize,
};

int CRYPTO_Init(void)
{
	return (0 > sodium_init()) ? VPN_ECRYPTO : VPN_OK;
}

i_crypto_t CRYPTO_CreateSodium(void)
{
	i_crypto_t iface = { &CRYPTO_SODIUM_VTBL, NULL };

	return iface;
}

void CRYPTO_Zeroize(void* ptr, size_t len)
{
	if (NULL != ptr)
	{
		sodium_memzero(ptr, len);
	}
}

int CRYPTO_HkdfExtract(uint8_t* prk, const uint8_t* salt, size_t salt_len, const uint8_t* ikm,
                       size_t ikm_len)
{
	static const uint8_t zero_salt[CRYPTO_HASH_SIZE] = { 0 };
	crypto_auth_hmacsha256_state st;

	if (NULL == prk || (NULL == salt && 0 != salt_len) || (NULL == ikm && 0 != ikm_len))
	{
		return VPN_EINVAL;
	}
	if (0 == salt_len)
	{
		salt = zero_salt;
		salt_len = sizeof(zero_salt);
	}
	crypto_auth_hmacsha256_init(&st, salt, salt_len);
	if (0 != ikm_len)
	{
		crypto_auth_hmacsha256_update(&st, ikm, ikm_len);
	}
	crypto_auth_hmacsha256_final(&st, prk);
	sodium_memzero(&st, sizeof(st));
	return VPN_OK;
}

int CRYPTO_HkdfExpand(uint8_t* out, size_t out_len, const uint8_t* prk, const uint8_t* info,
                      size_t info_len)
{
	crypto_auth_hmacsha256_state st;
	uint8_t block[CRYPTO_HASH_SIZE];
	size_t done = 0;
	uint8_t counter = 0;

	if (NULL == out || NULL == prk || (NULL == info && 0 != info_len) || 0 == out_len ||
	    CRYPTO_HKDF_MAX_OUT < out_len)
	{
		return VPN_EINVAL;
	}
	while (done < out_len)
	{
		size_t take = out_len - done;

		++counter;
		crypto_auth_hmacsha256_init(&st, prk, CRYPTO_HASH_SIZE);
		if (1 < counter)
		{
			crypto_auth_hmacsha256_update(&st, block, sizeof(block));
		}
		if (0 != info_len)
		{
			crypto_auth_hmacsha256_update(&st, info, info_len);
		}
		crypto_auth_hmacsha256_update(&st, &counter, 1);
		crypto_auth_hmacsha256_final(&st, block);
		if (take > sizeof(block))
		{
			take = sizeof(block);
		}
		memcpy(out + done, block, take);
		done += take;
	}
	sodium_memzero(&st, sizeof(st));
	sodium_memzero(block, sizeof(block));
	return VPN_OK;
}

static int CRYPTO_SodiumKxKeypair(void* self, uint8_t* pub, uint8_t* secret)
{
	(void)self;
	randombytes_buf(secret, CRYPTO_KX_SECRET_SIZE);
	if (0 != crypto_scalarmult_curve25519_base(pub, secret))
	{
		sodium_memzero(secret, CRYPTO_KX_SECRET_SIZE);
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

static int CRYPTO_SodiumKxShared(void* self, uint8_t* shared, const uint8_t* my_secret,
                                 const uint8_t* peer_pub)
{
	(void)self;
	if (0 != crypto_scalarmult_curve25519(shared, my_secret, peer_pub))
	{
		sodium_memzero(shared, CRYPTO_KEY_SIZE);
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

static int CRYPTO_SodiumSignSeedKeypair(void* self, uint8_t* pub, uint8_t* secret,
                                        const uint8_t* seed)
{
	(void)self;
	return (0 == crypto_sign_seed_keypair(pub, secret, seed)) ? VPN_OK : VPN_ECRYPTO;
}

static int CRYPTO_SodiumSign(void* self, uint8_t* sig, const uint8_t* msg, size_t msg_len,
                             const uint8_t* secret)
{
	(void)self;
	return (0 == crypto_sign_detached(sig, NULL, msg, msg_len, secret)) ? VPN_OK : VPN_ECRYPTO;
}

static bool CRYPTO_SodiumVerify(void* self, const uint8_t* sig, const uint8_t* msg, size_t msg_len,
                                const uint8_t* pub)
{
	(void)self;
	return 0 == crypto_sign_verify_detached(sig, msg, msg_len, pub);
}

static int CRYPTO_SodiumSha256(void* self, uint8_t* out, const uint8_t* in, size_t in_len)
{
	(void)self;
	return (0 == crypto_hash_sha256(out, in, in_len)) ? VPN_OK : VPN_ECRYPTO;
}

static int CRYPTO_SodiumHkdfExtract(void* self, uint8_t* prk, const uint8_t* salt, size_t salt_len,
                                    const uint8_t* ikm, size_t ikm_len)
{
	(void)self;
	return CRYPTO_HkdfExtract(prk, salt, salt_len, ikm, ikm_len);
}

static int CRYPTO_SodiumHkdfExpand(void* self, uint8_t* out, size_t out_len, const uint8_t* prk,
                                   const uint8_t* info, size_t info_len)
{
	(void)self;
	return CRYPTO_HkdfExpand(out, out_len, prk, info, info_len);
}

static int CRYPTO_SodiumAeadSeal(void* self, uint8_t* out, const uint8_t* in, size_t in_len,
                                 const uint8_t* aad, size_t aad_len, const uint8_t* key,
                                 const uint8_t* nonce)
{
	unsigned long long out_len = 0;

	(void)self;
	if (0 != crypto_aead_chacha20poly1305_ietf_encrypt(out, &out_len, in, in_len, aad, aad_len,
	                                                   NULL, nonce, key))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

static int CRYPTO_SodiumAeadOpen(void* self, uint8_t* out, const uint8_t* in, size_t in_len,
                                 const uint8_t* aad, size_t aad_len, const uint8_t* key,
                                 const uint8_t* nonce)
{
	unsigned long long out_len = 0;

	(void)self;
	if (CRYPTO_TAG_SIZE > in_len)
	{
		return VPN_ECRYPTO;
	}
	if (0 != crypto_aead_chacha20poly1305_ietf_decrypt(out, &out_len, NULL, in, in_len, aad,
	                                                   aad_len, nonce, key))
	{
		return VPN_ECRYPTO;
	}
	return VPN_OK;
}

static void CRYPTO_SodiumRandom(void* self, uint8_t* buf, size_t len)
{
	(void)self;
	randombytes_buf(buf, len);
}

static void CRYPTO_SodiumZeroize(void* self, void* ptr, size_t len)
{
	(void)self;
	CRYPTO_Zeroize(ptr, len);
}
