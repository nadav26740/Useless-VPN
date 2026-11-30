#include "test_main.h"
#include "test_util.h"
#include "vpn/crypto.h"
#include "vpn/error.h"

typedef struct
{
	const char* ikm;
	const char* salt;
	const char* info;
	size_t okm_len;
	const char* prk;
	const char* okm;
} hkdf_vector_t;

/* RFC 5869 Appendix A, test cases 1-3 (SHA-256). */
static const hkdf_vector_t VECTORS[] = {
	{ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "000102030405060708090a0b0c",
	  "f0f1f2f3f4f5f6f7f8f9", 42,
	  "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5",
	  "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" },
	{ "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	  "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
	  "404142434445464748494a4b4c4d4e4f",
	  "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
	  "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
	  "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
	  "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
	  "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
	  "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
	  82, "06a6b88c5853361a06104c9ceb35b45cef760014904671014a193f40c15fc244",
	  "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c"
	  "59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71"
	  "cc30c58179ec3e87c14c01d5c1f3434f1d87" },
	{ "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b", "", "", 42,
	  "19ef24a32c717b167f33a91d6f648bdf96596776afdb6377ac434c1c293ccb04",
	  "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8" },
};

static void run_vector(int* test_failed_, const hkdf_vector_t* v)
{
	uint8_t ikm[128];
	uint8_t salt[128];
	uint8_t info[128];
	uint8_t prk_expected[32];
	uint8_t okm_expected[128];
	uint8_t prk[32];
	uint8_t okm[128];
	size_t ikm_len = TU_Hex(v->ikm, ikm, sizeof(ikm));
	size_t salt_len = TU_Hex(v->salt, salt, sizeof(salt));
	size_t info_len = TU_Hex(v->info, info, sizeof(info));

	ASSERT_EQ_INT(32, TU_Hex(v->prk, prk_expected, sizeof(prk_expected)));
	ASSERT_EQ_INT(v->okm_len, TU_Hex(v->okm, okm_expected, sizeof(okm_expected)));
	ASSERT_EQ_INT(VPN_OK, CRYPTO_HkdfExtract(prk, 0 == salt_len ? NULL : salt, salt_len, ikm,
	                                         ikm_len));
	ASSERT_MEM_EQ(prk_expected, prk, 32);
	ASSERT_EQ_INT(VPN_OK,
	              CRYPTO_HkdfExpand(okm, v->okm_len, prk, 0 == info_len ? NULL : info, info_len));
	ASSERT_MEM_EQ(okm_expected, okm, v->okm_len);
}

TEST(rfc5869_case_1)
{
	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
	run_vector(test_failed_, &VECTORS[0]);
}

TEST(rfc5869_case_2)
{
	run_vector(test_failed_, &VECTORS[1]);
}

TEST(rfc5869_case_3)
{
	run_vector(test_failed_, &VECTORS[2]);
}

TEST(through_interface)
{
	i_crypto_t c = CRYPTO_CreateSodium();
	uint8_t ikm[64];
	uint8_t salt[64];
	uint8_t info[64];
	uint8_t okm_expected[64];
	uint8_t prk[32];
	uint8_t okm[42];
	size_t ikm_len = TU_Hex(VECTORS[0].ikm, ikm, sizeof(ikm));
	size_t salt_len = TU_Hex(VECTORS[0].salt, salt, sizeof(salt));
	size_t info_len = TU_Hex(VECTORS[0].info, info, sizeof(info));

	TU_Hex(VECTORS[0].okm, okm_expected, sizeof(okm_expected));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->hkdf_extract(c.self, prk, salt, salt_len, ikm, ikm_len));
	ASSERT_EQ_INT(VPN_OK, c.vtbl->hkdf_expand(c.self, okm, sizeof(okm), prk, info, info_len));
	ASSERT_MEM_EQ(okm_expected, okm, sizeof(okm));
}

TEST(expand_limits)
{
	uint8_t prk[32] = { 0 };
	uint8_t out[8];

	ASSERT_EQ_INT(VPN_EINVAL, CRYPTO_HkdfExpand(out, 0, prk, NULL, 0));
	ASSERT_EQ_INT(VPN_EINVAL, CRYPTO_HkdfExpand(out, CRYPTO_HKDF_MAX_OUT + 1, prk, NULL, 0));
	ASSERT_EQ_INT(VPN_EINVAL, CRYPTO_HkdfExpand(out, sizeof(out), NULL, NULL, 0));
	ASSERT_EQ_INT(VPN_EINVAL, CRYPTO_HkdfExtract(prk, NULL, 3, NULL, 0));
}
