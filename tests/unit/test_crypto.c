#include "test_main.h"
#include "vpn/crypto.h"
#include "vpn/error.h"

static i_crypto_t crypto(void)
{
	return CRYPTO_CreateSodium();
}

static void fill(uint8_t* p, size_t len, uint8_t start)
{
	size_t i = 0;

	for (i = 0; len > i; ++i)
	{
		p[i] = (uint8_t)(start + i);
	}
}

TEST(init)
{
	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
}

TEST(aead_round_trip)
{
	i_crypto_t c = crypto();
	uint8_t key[CRYPTO_KEY_SIZE];
	uint8_t nonce[CRYPTO_NONCE_SIZE] = { 0 };
	uint8_t aad[10];
	uint8_t msg[100];
	uint8_t sealed[100 + CRYPTO_TAG_SIZE];
	uint8_t opened[100];

	fill(key, sizeof(key), 1);
	fill(aad, sizeof(aad), 50);
	fill(msg, sizeof(msg), 7);
	nonce[11] = 3;
	ASSERT_EQ_INT(VPN_OK, c.vtbl->aead_seal(c.self, sealed, msg, sizeof(msg), aad, sizeof(aad), key,
	                                        nonce));
	ASSERT_TRUE(0 != memcmp(sealed, msg, sizeof(msg)));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->aead_open(c.self, opened, sealed, sizeof(sealed), aad,
	                                        sizeof(aad), key, nonce));
	ASSERT_MEM_EQ(msg, opened, sizeof(msg));
}

TEST(aead_in_place_matches_out_of_place)
{
	i_crypto_t c = crypto();
	uint8_t key[CRYPTO_KEY_SIZE];
	uint8_t nonce[CRYPTO_NONCE_SIZE] = { 0 };
	uint8_t msg[64];
	uint8_t out_of_place[64 + CRYPTO_TAG_SIZE];
	uint8_t in_place[64 + CRYPTO_TAG_SIZE];

	fill(key, sizeof(key), 9);
	fill(msg, sizeof(msg), 0);
	memcpy(in_place, msg, sizeof(msg));
	ASSERT_EQ_INT(VPN_OK,
	              c.vtbl->aead_seal(c.self, out_of_place, msg, sizeof(msg), NULL, 0, key, nonce));
	ASSERT_EQ_INT(VPN_OK,
	              c.vtbl->aead_seal(c.self, in_place, in_place, sizeof(msg), NULL, 0, key, nonce));
	ASSERT_MEM_EQ(out_of_place, in_place, sizeof(in_place));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->aead_open(c.self, in_place, in_place, sizeof(in_place), NULL, 0,
	                                        key, nonce));
	ASSERT_MEM_EQ(msg, in_place, sizeof(msg));
}

TEST(aead_tamper_header_ciphertext_tag)
{
	i_crypto_t c = crypto();
	uint8_t key[CRYPTO_KEY_SIZE];
	uint8_t nonce[CRYPTO_NONCE_SIZE] = { 0 };
	uint8_t aad[10];
	uint8_t msg[32];
	uint8_t sealed[32 + CRYPTO_TAG_SIZE];
	uint8_t work[32 + CRYPTO_TAG_SIZE];
	uint8_t aad_work[10];
	uint8_t out[32];
	size_t positions[] = { 0, 31, 32, 47 };
	size_t i = 0;

	fill(key, sizeof(key), 3);
	fill(aad, sizeof(aad), 1);
	fill(msg, sizeof(msg), 2);
	ASSERT_EQ_INT(VPN_OK, c.vtbl->aead_seal(c.self, sealed, msg, sizeof(msg), aad, sizeof(aad), key,
	                                        nonce));
	for (i = 0; sizeof(aad) > i; ++i)
	{
		memcpy(aad_work, aad, sizeof(aad));
		aad_work[i] ^= 0x01;
		ASSERT_EQ_INT(VPN_ECRYPTO, c.vtbl->aead_open(c.self, out, sealed, sizeof(sealed), aad_work,
		                                             sizeof(aad_work), key, nonce));
	}
	for (i = 0; 4 > i; ++i)
	{
		memcpy(work, sealed, sizeof(sealed));
		work[positions[i]] ^= 0x80;
		ASSERT_EQ_INT(VPN_ECRYPTO, c.vtbl->aead_open(c.self, out, work, sizeof(work), aad,
		                                             sizeof(aad), key, nonce));
	}
	nonce[0] = 1;
	ASSERT_EQ_INT(VPN_ECRYPTO, c.vtbl->aead_open(c.self, out, sealed, sizeof(sealed), aad,
	                                             sizeof(aad), key, nonce));
	ASSERT_EQ_INT(VPN_ECRYPTO,
	              c.vtbl->aead_open(c.self, out, sealed, CRYPTO_TAG_SIZE - 1, aad, 10, key, nonce));
}

TEST(sign_verify)
{
	i_crypto_t c = crypto();
	uint8_t seed[CRYPTO_SIGN_SEED_SIZE];
	uint8_t pub[CRYPTO_SIGN_PUB_SIZE];
	uint8_t pub2[CRYPTO_SIGN_PUB_SIZE];
	uint8_t secret[CRYPTO_SIGN_SECRET_SIZE];
	uint8_t sig[CRYPTO_SIG_SIZE];
	const uint8_t msg[] = "useless-vpn-v1 server hello and a hash";

	fill(seed, sizeof(seed), 42);
	ASSERT_EQ_INT(VPN_OK, c.vtbl->sign_seed_keypair(c.self, pub, secret, seed));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->sign_seed_keypair(c.self, pub2, secret, seed));
	ASSERT_MEM_EQ(pub, pub2, sizeof(pub));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->sign(c.self, sig, msg, sizeof(msg), secret));
	ASSERT_TRUE(c.vtbl->verify(c.self, sig, msg, sizeof(msg), pub));
	sig[5] ^= 1;
	ASSERT_TRUE(!c.vtbl->verify(c.self, sig, msg, sizeof(msg), pub));
	sig[5] ^= 1;
	ASSERT_TRUE(!c.vtbl->verify(c.self, sig, msg, sizeof(msg) - 1, pub));
	pub[0] ^= 1;
	ASSERT_TRUE(!c.vtbl->verify(c.self, sig, msg, sizeof(msg), pub));
	c.vtbl->zeroize(c.self, secret, sizeof(secret));
}

TEST(x25519_agreement)
{
	i_crypto_t c = crypto();
	uint8_t pa[32];
	uint8_t sa[32];
	uint8_t pb[32];
	uint8_t sb[32];
	uint8_t k1[32];
	uint8_t k2[32];

	ASSERT_EQ_INT(VPN_OK, c.vtbl->kx_keypair(c.self, pa, sa));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->kx_keypair(c.self, pb, sb));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->kx_shared(c.self, k1, sa, pb));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->kx_shared(c.self, k2, sb, pa));
	ASSERT_MEM_EQ(k1, k2, 32);
}

TEST(x25519_rejects_all_zero_output)
{
	i_crypto_t c = crypto();
	uint8_t pub[32];
	uint8_t secret[32];
	uint8_t zero_point[32] = { 0 };
	uint8_t one_point[32] = { 1 };
	uint8_t shared[32];
	uint8_t zero[32] = { 0 };

	ASSERT_EQ_INT(VPN_OK, c.vtbl->kx_keypair(c.self, pub, secret));
	memset(shared, 0xFF, sizeof(shared));
	ASSERT_EQ_INT(VPN_ECRYPTO, c.vtbl->kx_shared(c.self, shared, secret, zero_point));
	ASSERT_MEM_EQ(zero, shared, 32);
	ASSERT_EQ_INT(VPN_ECRYPTO, c.vtbl->kx_shared(c.self, shared, secret, one_point));
}

TEST(sha256_known_answer)
{
	i_crypto_t c = crypto();
	uint8_t out[32];
	/* SHA-256("abc") */
	const uint8_t expected[32] = { 0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
		                           0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
		                           0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad };

	ASSERT_EQ_INT(VPN_OK, c.vtbl->sha256(c.self, out, (const uint8_t*)"abc", 3));
	ASSERT_MEM_EQ(expected, out, 32);
}

TEST(random_and_zeroize)
{
	i_crypto_t c = crypto();
	uint8_t a[32] = { 0 };
	uint8_t zero[32] = { 0 };

	c.vtbl->random(c.self, a, sizeof(a));
	ASSERT_TRUE(0 != memcmp(a, zero, sizeof(a)));
	c.vtbl->zeroize(c.self, a, sizeof(a));
	ASSERT_MEM_EQ(zero, a, sizeof(a));
}
