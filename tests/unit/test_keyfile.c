#include "test_main.h"
#include "test_util.h"
#include "vpn/crypto.h"
#include "vpn/error.h"
#include "vpn/keyfile.h"

#include <sodium.h>

static const uint8_t SEED[32] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	                              17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32 };

TEST(base64_round_trip_and_strictness)
{
	char b64[KEYFILE_B64_KEY_SIZE];
	uint8_t back[40];
	size_t n = 0;

	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
	ASSERT_EQ_INT(VPN_OK, KEYFILE_Base64Encode(SEED, 32, b64, sizeof(b64)));
	ASSERT_EQ_INT(44, strlen(b64));
	ASSERT_TRUE('=' == b64[43]);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_Base64Decode(b64, strlen(b64), back, sizeof(back), &n));
	ASSERT_EQ_INT(32, n);
	ASSERT_MEM_EQ(SEED, back, 32);
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_Base64Encode(SEED, 32, b64, 44));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_Base64Decode("AAA", 3, back, sizeof(back), &n));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_Base64Decode("AA==x", 5, back, sizeof(back), &n));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_Base64Decode("A A=", 4, back, sizeof(back), &n));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_Base64Decode("Zm9v", 4, back, sizeof(back), &n));
	ASSERT_EQ_INT(3, n);
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_DecodeKey("Zm9v", back));
}

TEST(seed_save_load_and_public_key)
{
	char dir[256];
	char path[300];
	uint8_t seed[32];
	uint8_t pub[32];
	uint8_t pub2[32];
	uint8_t secret[64];
	struct stat st;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/client_key", dir);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_SaveSeed(path, SEED, false));
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_EQ_INT(0600, st.st_mode & 07777);
	ASSERT_EQ_INT(VPN_EBUSY, KEYFILE_SaveSeed(path, SEED, false));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_MEM_EQ(SEED, seed, 32);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_PublicFromSeed(seed, pub));
	crypto_sign_seed_keypair(pub2, secret, SEED);
	ASSERT_MEM_EQ(pub2, pub, 32);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_SaveSeed(path, pub, true));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_MEM_EQ(pub, seed, 32);
	TU_RemoveDir(dir);
}

TEST(seed_permission_and_owner_checks)
{
	char dir[256];
	char path[300];
	char link_path[300];
	uint8_t seed[32];

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/key", dir);
	snprintf(link_path, sizeof(link_path), "%s/link", dir);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_SaveSeed(path, SEED, false));
	chmod(path, 0640);
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_LoadSeed(path, getuid(), seed));
	chmod(path, 0644);
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_LoadSeed(path, getuid(), seed));
	chmod(path, 0400);
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_LoadSeed(path, getuid(), seed));
	chmod(path, 0600);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_LoadSeed(path, getuid() + 1, seed));
	ASSERT_EQ_INT(0, symlink(path, link_path));
	ASSERT_EQ_INT(VPN_EIO, KEYFILE_LoadSeed(link_path, getuid(), seed));
	ASSERT_EQ_INT(VPN_EIO, KEYFILE_LoadSeed("/nonexistent/key", getuid(), seed));
	TU_RemoveDir(dir);
}

TEST(seed_file_content_rules)
{
	char dir[256];
	char path[300];
	char text[200];
	char b64[KEYFILE_B64_KEY_SIZE];
	uint8_t seed[32];

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/key", dir);
	KEYFILE_Base64Encode(SEED, 32, b64, sizeof(b64));
	snprintf(text, sizeof(text), "# host key\n\n  %s  \n", b64);
	ASSERT_EQ_INT(0, TU_WriteFile(path, text, 0600));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_MEM_EQ(SEED, seed, 32);
	snprintf(text, sizeof(text), "%s\n%s\n", b64, b64);
	ASSERT_EQ_INT(0, TU_WriteFile(path, text, 0600));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_EQ_INT(0, TU_WriteFile(path, "# only a comment\n", 0600));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_LoadSeed(path, getuid(), seed));
	ASSERT_EQ_INT(0, TU_WriteFile(path, "Zm9v\n", 0600));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_LoadSeed(path, getuid(), seed));
	TU_RemoveDir(dir);
}

TEST(fingerprint_format)
{
	uint8_t pub[32];
	uint8_t hash[32];
	char fp[KEYFILE_FINGERPRINT_SIZE];
	char expected[KEYFILE_FINGERPRINT_SIZE];

	KEYFILE_PublicFromSeed(SEED, pub);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_Fingerprint(pub, fp, sizeof(fp)));
	ASSERT_EQ_INT(0, strncmp("SHA256:", fp, 7));
	ASSERT_EQ_INT(50, strlen(fp));
	ASSERT_TRUE(NULL == strchr(fp, '='));
	crypto_hash_sha256(hash, pub, 32);
	memcpy(expected, "SHA256:", 7);
	sodium_bin2base64(expected + 7, sizeof(expected) - 7, hash, 32,
	                  sodium_base64_VARIANT_ORIGINAL_NO_PADDING);
	ASSERT_TRUE(0 == strcmp(expected, fp));
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_Fingerprint(pub, fp, 50));
}

TEST(public_text)
{
	uint8_t pub[32];
	uint8_t back[32];
	char text[KEYFILE_PUBLIC_TEXT_SIZE];

	KEYFILE_PublicFromSeed(SEED, pub);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FormatPublic(pub, text, sizeof(text)));
	ASSERT_EQ_INT(0, strncmp("ed25519 ", text, 8));
	ASSERT_EQ_INT(52, strlen(text));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_DecodeKey(text + 8, back));
	ASSERT_MEM_EQ(pub, back, 32);
}

TEST(known_hosts_line_parse)
{
	uint8_t pub[32];
	char line[KEYFILE_KNOWN_HOST_LINE_SIZE];
	char text[200];
	known_host_t e;

	KEYFILE_PublicFromSeed(SEED, pub);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FormatKnownHostLine("203.0.113.10", pub, line, sizeof(line)));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_ParseKnownHostLine(line, &e));
	ASSERT_TRUE(0 == strcmp("203.0.113.10", e.ip));
	ASSERT_MEM_EQ(pub, e.pub, 32);
	snprintf(text, sizeof(text), "  %s\t\r", line);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_ParseKnownHostLine(text, &e));
	ASSERT_EQ_INT(VPN_EAGAIN, KEYFILE_ParseKnownHostLine("# comment", &e));
	ASSERT_EQ_INT(VPN_EAGAIN, KEYFILE_ParseKnownHostLine("   ", &e));
	snprintf(text, sizeof(text), "%s extra", line);
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_ParseKnownHostLine(text, &e));
	snprintf(text, sizeof(text), "999.0.0.1 %s", line + 13);
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_ParseKnownHostLine(text, &e));
	snprintf(text, sizeof(text), "1.2.3.4 rsa %s", line + 21);
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_ParseKnownHostLine(text, &e));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_ParseKnownHostLine("1.2.3.4 ed25519 Zm9v", &e));
	ASSERT_EQ_INT(VPN_EINVAL, KEYFILE_FormatKnownHostLine("host", pub, line, sizeof(line)));
}

TEST(known_hosts_find_and_put)
{
	char dir[256];
	char path[300];
	uint8_t pub_a[32];
	uint8_t pub_b[32];
	uint8_t got[32];
	uint8_t seed_b[32];
	char line_a[KEYFILE_KNOWN_HOST_LINE_SIZE];
	char original[400];
	char* text = NULL;
	struct stat st;
	bool found = true;

	ASSERT_EQ_INT(0, TU_MakeTempDir(dir, sizeof(dir)));
	snprintf(path, sizeof(path), "%s/known_hosts", dir);
	KEYFILE_PublicFromSeed(SEED, pub_a);
	memset(seed_b, 0x42, sizeof(seed_b));
	KEYFILE_PublicFromSeed(seed_b, pub_b);

	ASSERT_EQ_INT(VPN_OK, KEYFILE_FindKnownHost(path, "10.0.0.1", got, &found));
	ASSERT_TRUE(!found);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_PutKnownHost(path, "10.0.0.1", pub_a));
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_EQ_INT(0644, st.st_mode & 07777);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FindKnownHost(path, "10.0.0.1", got, &found));
	ASSERT_TRUE(found);
	ASSERT_MEM_EQ(pub_a, got, 32);

	KEYFILE_FormatKnownHostLine("10.0.0.2", pub_a, line_a, sizeof(line_a));
	snprintf(original, sizeof(original), "# my servers\n%s\n\n", line_a);
	ASSERT_EQ_INT(0, TU_WriteFile(path, original, 0640));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_PutKnownHost(path, "10.0.0.3", pub_b));
	text = TU_ReadFile(path, NULL);
	ASSERT_EQ_INT(0, strncmp(original, text, strlen(original)));
	free(text);
	ASSERT_EQ_INT(0, stat(path, &st));
	ASSERT_EQ_INT(0640, st.st_mode & 07777);
	/* replace keeps the line position and the other lines */
	ASSERT_EQ_INT(VPN_OK, KEYFILE_PutKnownHost(path, "10.0.0.2", pub_b));
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FindKnownHost(path, "10.0.0.2", got, &found));
	ASSERT_TRUE(found);
	ASSERT_MEM_EQ(pub_b, got, 32);
	text = TU_ReadFile(path, NULL);
	ASSERT_EQ_INT(0, strncmp("# my servers\n10.0.0.2 ed25519 ", text, 30));
	ASSERT_TRUE(NULL == strstr(text, line_a));
	free(text);
	ASSERT_EQ_INT(VPN_OK, KEYFILE_FindKnownHost(path, "10.0.0.9", got, &found));
	ASSERT_TRUE(!found);

	ASSERT_EQ_INT(0, TU_WriteFile(path, "garbage line\n", 0644));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_FindKnownHost(path, "10.0.0.2", got, &found));
	ASSERT_EQ_INT(VPN_EPROTO, KEYFILE_PutKnownHost(path, "10.0.0.2", pub_a));
	text = TU_ReadFile(path, NULL);
	ASSERT_TRUE(0 == strcmp("garbage line\n", text));
	free(text);
	TU_RemoveDir(dir);
}
