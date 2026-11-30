#include "test_main.h"
#include "vpn/error.h"
#include "vpn/handshake.h"
#include "vpn/keys.h"
#include "vpn/protocol.h"

typedef struct
{
	i_crypto_t c;
	uint8_t host_pub[32];
	uint8_t host_secret[64];
	uint8_t client_pub[32];
	uint8_t client_secret[64];
	uint8_t eph_pub_c[32];
	uint8_t eph_sec_c[32];
	uint8_t eph_pub_s[32];
	uint8_t eph_sec_s[32];
	uint8_t ch[HS_CLIENT_HELLO_SIZE];
	uint8_t sh[HS_SERVER_HELLO_SIZE];
	uint8_t h_server[32];
} hs_fixture_t;

static int run_handshake(hs_fixture_t* f)
{
	uint8_t seed[32];
	hs_client_hello_t ch;
	hs_server_hello_t sh;

	if (VPN_OK != CRYPTO_Init())
	{
		return -1;
	}
	f->c = CRYPTO_CreateSodium();
	memset(seed, 0x01, sizeof(seed));
	f->c.vtbl->sign_seed_keypair(f->c.self, f->host_pub, f->host_secret, seed);
	memset(seed, 0x02, sizeof(seed));
	f->c.vtbl->sign_seed_keypair(f->c.self, f->client_pub, f->client_secret, seed);
	f->c.vtbl->kx_keypair(f->c.self, f->eph_pub_c, f->eph_sec_c);
	f->c.vtbl->kx_keypair(f->c.self, f->eph_pub_s, f->eph_sec_s);

	memset(&ch, 0, sizeof(ch));
	ch.version = VPN_PROTOCOL_VERSION;
	ch.unix_time = 1764521520;
	f->c.vtbl->random(f->c.self, ch.nonce, sizeof(ch.nonce));
	memcpy(ch.eph_pub, f->eph_pub_c, 32);
	HS_EncodeClientHello(&ch, f->ch);

	memset(&sh, 0, sizeof(sh));
	sh.version = VPN_PROTOCOL_VERSION;
	sh.unix_time = 1764521521;
	f->c.vtbl->random(f->c.self, sh.nonce, sizeof(sh.nonce));
	memcpy(sh.eph_pub, f->eph_pub_s, 32);
	memcpy(sh.server_pub, f->host_pub, 32);
	HS_EncodeServerHello(&sh, f->sh);
	return HS_SignServerHello(f->c, f->sh, f->ch, f->host_secret, f->h_server);
}

TEST(sizes_and_types)
{
	uint8_t rej[HS_REJECT_SIZE];
	uint16_t code = 0;
	hs_fixture_t f;
	hs_client_hello_t ch;
	hs_server_hello_t sh;

	ASSERT_EQ_INT(75, HS_CLIENT_HELLO_SIZE);
	ASSERT_EQ_INT(171, HS_SERVER_HELLO_SIZE);
	ASSERT_EQ_INT(3, HS_REJECT_SIZE);
	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	ASSERT_EQ_INT(HS_TYPE_CLIENT_HELLO, HS_PeekType(f.ch, sizeof(f.ch)));
	ASSERT_EQ_INT(HS_TYPE_SERVER_HELLO, HS_PeekType(f.sh, sizeof(f.sh)));
	ASSERT_EQ_INT(VPN_OK, HS_DecodeClientHello(f.ch, sizeof(f.ch), &ch));
	ASSERT_EQ_INT(VPN_EPROTO, HS_DecodeClientHello(f.ch, sizeof(f.ch) - 1, &ch));
	ASSERT_EQ_INT(VPN_EPROTO, HS_DecodeClientHello(f.sh, sizeof(f.ch), &ch));
	ASSERT_EQ_INT(VPN_OK, HS_DecodeServerHello(f.sh, sizeof(f.sh), &sh));
	ASSERT_EQ_INT(VPN_EPROTO, HS_DecodeServerHello(f.sh, sizeof(f.sh) + 1, &sh));
	ASSERT_EQ_INT(VPN_PROTOCOL_VERSION, sh.version);
	ASSERT_TRUE(1764521521 == sh.unix_time);
	ASSERT_MEM_EQ(f.host_pub, sh.server_pub, 32);
	ASSERT_MEM_EQ(f.sh + 107, sh.sig, 64);

	HS_EncodeReject(0x0002, rej);
	ASSERT_EQ_INT(0x7F, rej[0]);
	ASSERT_EQ_INT(0x00, rej[1]);
	ASSERT_EQ_INT(0x02, rej[2]);
	ASSERT_EQ_INT(HS_TYPE_REJECT, HS_PeekType(rej, sizeof(rej)));
	ASSERT_EQ_INT(VPN_OK, HS_DecodeReject(rej, sizeof(rej), &code));
	ASSERT_EQ_INT(2, code);
	ASSERT_EQ_INT(VPN_EPROTO, HS_DecodeReject(rej, 2, &code));
	rej[0] = 0x03;
	ASSERT_EQ_INT(VPN_EPROTO, HS_PeekType(rej, sizeof(rej)));
}

TEST(client_hello_layout)
{
	hs_client_hello_t ch;
	uint8_t out[HS_CLIENT_HELLO_SIZE];

	memset(&ch, 0, sizeof(ch));
	ch.version = 1;
	ch.unix_time = UINT64_C(0x0102030405060708);
	memset(ch.nonce, 0xAA, 32);
	memset(ch.eph_pub, 0xBB, 32);
	HS_EncodeClientHello(&ch, out);
	ASSERT_EQ_INT(0x01, out[0]);
	ASSERT_EQ_INT(0x00, out[1]);
	ASSERT_EQ_INT(0x01, out[2]);
	ASSERT_EQ_INT(0x01, out[3]);
	ASSERT_EQ_INT(0x08, out[10]);
	ASSERT_EQ_INT(0xAA, out[11]);
	ASSERT_EQ_INT(0xAA, out[42]);
	ASSERT_EQ_INT(0xBB, out[43]);
	ASSERT_EQ_INT(0xBB, out[74]);
}

TEST(transcript_covers_the_right_bytes)
{
	hs_fixture_t f;
	uint8_t manual[HS_CLIENT_HELLO_SIZE + 107];
	uint8_t expected[32];
	uint8_t h[32];

	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	memcpy(manual, f.ch, HS_CLIENT_HELLO_SIZE);
	memcpy(manual + HS_CLIENT_HELLO_SIZE, f.sh, 107);
	f.c.vtbl->sha256(f.c.self, expected, manual, sizeof(manual));
	ASSERT_MEM_EQ(expected, f.h_server, 32);
	/* the signature bytes are not part of H */
	f.sh[150] ^= 0xFF;
	ASSERT_EQ_INT(VPN_OK, HS_TranscriptHash(f.c, f.ch, f.sh, h));
	ASSERT_MEM_EQ(expected, h, 32);
	/* every other ServerHello byte is */
	f.sh[106] ^= 0x01;
	ASSERT_EQ_INT(VPN_OK, HS_TranscriptHash(f.c, f.ch, f.sh, h));
	ASSERT_TRUE(0 != memcmp(expected, h, 32));
	f.sh[106] ^= 0x01;
	f.ch[74] ^= 0x01;
	ASSERT_EQ_INT(VPN_OK, HS_TranscriptHash(f.c, f.ch, f.sh, h));
	ASSERT_TRUE(0 != memcmp(expected, h, 32));
}

TEST(signature_verifies_and_labels_differ)
{
	hs_fixture_t f;
	uint8_t h[32];
	uint8_t sig[64];
	uint8_t msg[64];
	size_t n = strlen(VPN_LABEL_SERVER_HELLO);

	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	ASSERT_EQ_INT(VPN_OK, HS_VerifyServerHello(f.c, f.sh, f.ch, h));
	ASSERT_MEM_EQ(f.h_server, h, 32);
	memcpy(msg, VPN_LABEL_SERVER_HELLO, n);
	memcpy(msg + n, h, 32);
	ASSERT_TRUE(f.c.vtbl->verify(f.c.self, f.sh + 107, msg, n + 32, f.host_pub));

	ASSERT_EQ_INT(VPN_OK, HS_SignClientAuth(f.c, h, f.client_secret, sig));
	ASSERT_EQ_INT(VPN_OK, HS_VerifyClientAuth(f.c, h, f.client_pub, sig));
	/* a server-hello signature is not a valid client-auth signature (domain separation) */
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyClientAuth(f.c, h, f.host_pub, f.sh + 107));
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyClientAuth(f.c, h, f.host_pub, sig));
}

TEST(bad_signature_fails)
{
	hs_fixture_t f;
	uint8_t h[32];
	uint8_t sig[64];

	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	f.sh[120] ^= 0x04;
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyServerHello(f.c, f.sh, f.ch, h));
	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	f.sh[20] ^= 0x04; /* nonce_s changed after signing */
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyServerHello(f.c, f.sh, f.ch, h));
	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	f.ch[50] ^= 0x04; /* the client saw a different ClientHello */
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyServerHello(f.c, f.sh, f.ch, h));
	ASSERT_EQ_INT(VPN_OK, HS_SignClientAuth(f.c, f.h_server, f.client_secret, sig));
	sig[0] ^= 1;
	ASSERT_EQ_INT(VPN_ECRYPTO, HS_VerifyClientAuth(f.c, f.h_server, f.client_pub, sig));
}

TEST(both_sides_derive_identical_keys)
{
	hs_fixture_t f;
	uint8_t h_client[32];
	uint8_t shared_c[32];
	uint8_t shared_s[32];
	session_keys_t* kc = KEYS_Create(KEYS_ROLE_CLIENT);
	session_keys_t* ks = KEYS_Create(KEYS_ROLE_SERVER);
	const uint8_t* c1 = NULL;
	const uint8_t* s1 = NULL;
	const uint8_t* c2 = NULL;
	const uint8_t* s2 = NULL;

	ASSERT_EQ_INT(VPN_OK, run_handshake(&f));
	ASSERT_EQ_INT(VPN_OK, HS_VerifyServerHello(f.c, f.sh, f.ch, h_client));
	ASSERT_EQ_INT(VPN_OK, f.c.vtbl->kx_shared(f.c.self, shared_c, f.eph_sec_c, f.eph_pub_s));
	ASSERT_EQ_INT(VPN_OK, f.c.vtbl->kx_shared(f.c.self, shared_s, f.eph_sec_s, f.eph_pub_c));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveInitial(kc, f.c, shared_c, h_client));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveInitial(ks, f.c, shared_s, f.h_server));
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(kc, 0, &c1, &s1));
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(ks, 0, &c2, &s2));
	ASSERT_MEM_EQ(c1, c2, 32);
	ASSERT_MEM_EQ(s1, s2, 32);
	KEYS_Destroy(kc);
	KEYS_Destroy(ks);
}

TEST(clock_skew)
{
	ASSERT_TRUE(HS_ClockOk(1000, 1000));
	ASSERT_TRUE(HS_ClockOk(1010, 1000));
	ASSERT_TRUE(HS_ClockOk(990, 1000));
	ASSERT_TRUE(!HS_ClockOk(1011, 1000));
	ASSERT_TRUE(!HS_ClockOk(989, 1000));
	ASSERT_TRUE(!HS_ClockOk(0, UINT64_MAX));
}
