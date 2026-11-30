#include "test_main.h"
#include "vpn/error.h"
#include "vpn/packet.h"

typedef struct
{
	i_crypto_t crypto;
	session_keys_t* ck;
	session_keys_t* sk;
	packet_codec_t* client;
	packet_codec_t* server;
} codecs_t;

static int setup(codecs_t* c)
{
	uint8_t shared[32];
	uint8_t h[32];

	memset(shared, 0x5A, sizeof(shared));
	memset(h, 0xC3, sizeof(h));
	if (VPN_OK != CRYPTO_Init())
	{
		return -1;
	}
	c->crypto = CRYPTO_CreateSodium();
	c->ck = KEYS_Create(KEYS_ROLE_CLIENT);
	c->sk = KEYS_Create(KEYS_ROLE_SERVER);
	KEYS_DeriveInitial(c->ck, c->crypto, shared, h);
	KEYS_DeriveInitial(c->sk, c->crypto, shared, h);
	c->client = PKT_Create(c->crypto, c->ck);
	c->server = PKT_Create(c->crypto, c->sk);
	return (NULL == c->client || NULL == c->server) ? -1 : 0;
}

static void teardown(codecs_t* c)
{
	PKT_Destroy(c->client);
	PKT_Destroy(c->server);
	KEYS_Destroy(c->ck);
	KEYS_Destroy(c->sk);
}

static void load(packet_buffer_t* b, uint8_t* mem, size_t cap, const uint8_t* data, size_t len)
{
	BUF_Init(b, mem, cap, 16);
	memcpy(BUF_Put(b, len), data, len);
}

TEST(header_layout_big_endian)
{
	packet_header_t h = { 0x01, 0x07, UINT64_C(0x0102030405060708) };
	packet_header_t back;
	uint8_t out[PKT_HEADER_SIZE];
	const uint8_t expected[PKT_HEADER_SIZE] = { 0x01, 0x07, 1, 2, 3, 4, 5, 6, 7, 8 };

	PKT_EncodeHeader(&h, out);
	ASSERT_MEM_EQ(expected, out, PKT_HEADER_SIZE);
	ASSERT_EQ_INT(VPN_OK, PKT_DecodeHeader(out, sizeof(out), &back));
	ASSERT_EQ_INT(1, back.flags);
	ASSERT_EQ_INT(7, back.key_id);
	ASSERT_TRUE(h.counter == back.counter);
	ASSERT_TRUE(PKT_IsTunnel(&back));
	ASSERT_EQ_INT(VPN_EPROTO, PKT_DecodeHeader(out, 9, &back));
}

TEST(reserved_flag_bits_rejected)
{
	uint8_t raw[PKT_HEADER_SIZE] = { 0 };
	packet_header_t h;
	int bit = 0;

	for (bit = 1; 8 > bit; ++bit)
	{
		raw[0] = (uint8_t)(1u << bit);
		ASSERT_EQ_INT(VPN_EPROTO, PKT_DecodeHeader(raw, sizeof(raw), &h));
	}
	raw[0] = 0;
	ASSERT_EQ_INT(VPN_OK, PKT_DecodeHeader(raw, sizeof(raw), &h));
	ASSERT_TRUE(!PKT_IsTunnel(&h));
}

TEST(nonce_is_zero_prefix_and_counter)
{
	uint8_t nonce[12];
	const uint8_t expected[12] = { 0, 0, 0, 0, 0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18 };

	PKT_MakeNonce(UINT64_C(0xA1B2C3D4E5F60718), nonce);
	ASSERT_MEM_EQ(expected, nonce, 12);
}

TEST(seal_open_round_trip_both_directions)
{
	codecs_t c;
	uint8_t mem[256];
	uint8_t payload[100];
	packet_buffer_t b;
	packet_header_t h;
	int i = 0;

	ASSERT_EQ_INT(0, setup(&c));
	for (i = 0; 100 > i; ++i)
	{
		payload[i] = (uint8_t)i;
	}
	for (i = 0; 3 > i; ++i)
	{
		load(&b, mem, sizeof(mem), payload, sizeof(payload));
		ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, PKT_FLAG_TUNNEL));
		ASSERT_EQ_INT(sizeof(payload) + PKT_OVERHEAD, b.len);
		ASSERT_EQ_INT(16 - PKT_HEADER_SIZE, BUF_Headroom(&b));
		ASSERT_EQ_INT(VPN_OK, PKT_Open(c.server, &b, 0, &h));
		ASSERT_EQ_INT(i, h.counter);
		ASSERT_TRUE(PKT_IsTunnel(&h));
		ASSERT_EQ_INT(sizeof(payload), b.len);
		ASSERT_MEM_EQ(payload, BUF_Data(&b), sizeof(payload));
	}
	load(&b, mem, sizeof(mem), payload, 7);
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.server, &b, 0));
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.client, &b, 0, &h));
	ASSERT_TRUE(!PKT_IsTunnel(&h));
	ASSERT_MEM_EQ(payload, BUF_Data(&b), 7);
	/* a client can't open its own packets: the directions use different keys */
	load(&b, mem, sizeof(mem), payload, 7);
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, 0));
	ASSERT_EQ_INT(VPN_ECRYPTO, PKT_Open(c.client, &b, 0, &h));
	teardown(&c);
}

TEST(in_place_matches_out_of_place)
{
	codecs_t c;
	uint8_t mem[256];
	uint8_t payload[64];
	uint8_t aad[PKT_HEADER_SIZE];
	uint8_t nonce[12];
	uint8_t expected[64 + PKT_TAG_SIZE];
	const uint8_t* c2s = NULL;
	const uint8_t* s2c = NULL;
	packet_header_t h = { 0x01, 0, 0 };
	packet_buffer_t b;

	ASSERT_EQ_INT(0, setup(&c));
	memset(payload, 0x42, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(c.ck, 0, &c2s, &s2c));
	PKT_EncodeHeader(&h, aad);
	PKT_MakeNonce(0, nonce);
	ASSERT_EQ_INT(VPN_OK, c.crypto.vtbl->aead_seal(c.crypto.self, expected, payload,
	                                               sizeof(payload), aad, sizeof(aad), c2s, nonce));
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, PKT_FLAG_TUNNEL));
	ASSERT_MEM_EQ(aad, BUF_Data(&b), PKT_HEADER_SIZE);
	ASSERT_MEM_EQ(expected, BUF_Data(&b) + PKT_HEADER_SIZE, sizeof(expected));
	teardown(&c);
}

TEST(tamper_and_replay_rejected)
{
	codecs_t c;
	uint8_t mem[256];
	uint8_t copy[256];
	uint8_t payload[32] = { 1, 2, 3 };
	packet_buffer_t b;
	packet_buffer_t t;
	size_t sealed_len = 0;
	size_t pos = 0;

	ASSERT_EQ_INT(0, setup(&c));
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, PKT_FLAG_TUNNEL));
	sealed_len = b.len;
	memcpy(copy, mem, sizeof(mem));
	for (pos = 1; sealed_len > pos; pos += 7)
	{
		uint8_t work[256];

		memcpy(work, copy, sizeof(work));
		BUF_Init(&t, work, sizeof(work), b.off);
		BUF_Put(&t, sealed_len);
		BUF_Data(&t)[pos] ^= 0x10;
		ASSERT_TRUE(VPN_OK != PKT_Open(c.server, &t, 0, NULL));
	}
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.server, &b, 0, NULL));
	/* the very same packet again is a replay */
	BUF_Init(&t, copy, sizeof(copy), b.off - PKT_HEADER_SIZE);
	BUF_Put(&t, sealed_len);
	ASSERT_EQ_INT(VPN_ECRYPTO, PKT_Open(c.server, &t, 0, NULL));
	teardown(&c);
}

TEST(failed_auth_does_not_update_window)
{
	codecs_t c;
	uint8_t mem[256];
	uint8_t copy[256];
	uint8_t payload[8] = { 0 };
	packet_buffer_t b;
	packet_buffer_t bad;
	size_t sealed_len = 0;

	ASSERT_EQ_INT(0, setup(&c));
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, 0));
	sealed_len = b.len;
	memcpy(copy, mem, sizeof(mem));
	BUF_Init(&bad, copy, sizeof(copy), b.off);
	BUF_Put(&bad, sealed_len);
	BUF_Data(&bad)[sealed_len - 1] ^= 1;
	ASSERT_EQ_INT(VPN_ECRYPTO, PKT_Open(c.server, &bad, 0, NULL));
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.server, &b, 0, NULL));
	teardown(&c);
}

TEST(seal_needs_room_and_valid_flags)
{
	codecs_t c;
	uint8_t mem[64];
	packet_buffer_t b;

	ASSERT_EQ_INT(0, setup(&c));
	BUF_Init(&b, mem, sizeof(mem), 4);
	BUF_Put(&b, 10);
	ASSERT_EQ_INT(VPN_EINVAL, PKT_Seal(c.client, &b, 0));
	BUF_Init(&b, mem, sizeof(mem), 16);
	BUF_Put(&b, 40);
	ASSERT_EQ_INT(VPN_EINVAL, PKT_Seal(c.client, &b, 0));
	BUF_Init(&b, mem, sizeof(mem), 16);
	BUF_Put(&b, 10);
	ASSERT_EQ_INT(VPN_EINVAL, PKT_Seal(c.client, &b, 0x02));
	ASSERT_EQ_INT(0, KEYS_SendCounter(c.ck));
	BUF_Init(&b, mem, sizeof(mem), 16);
	BUF_Put(&b, PKT_OVERHEAD - 1);
	ASSERT_EQ_INT(VPN_EPROTO, PKT_Open(c.server, &b, 0, NULL));
	teardown(&c);
}

TEST(rekey_with_codec_and_server_switch)
{
	codecs_t c;
	uint8_t mem[256];
	uint8_t payload[20] = { 9 };
	uint8_t shared2[32];
	packet_buffer_t b;
	packet_header_t h;

	ASSERT_EQ_INT(0, setup(&c));
	memset(shared2, 0x99, sizeof(shared2));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(c.sk, c.crypto, shared2, 1, 0));
	/* server still sends key 0; the client hasn't rekeyed yet and can read it */
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.server, &b, 0));
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.client, &b, 0, &h));
	ASSERT_EQ_INT(0, h.key_id);
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(c.ck, c.crypto, shared2, 1, 0));
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.client, &b, PKT_FLAG_TUNNEL));
	ASSERT_TRUE(KEYS_SendSwitchPending(c.sk));
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.server, &b, 5, &h));
	ASSERT_EQ_INT(1, h.key_id);
	ASSERT_TRUE(!KEYS_SendSwitchPending(c.sk));
	load(&b, mem, sizeof(mem), payload, sizeof(payload));
	ASSERT_EQ_INT(VPN_OK, PKT_Seal(c.server, &b, 0));
	ASSERT_EQ_INT(VPN_OK, PKT_Open(c.client, &b, 5, &h));
	ASSERT_EQ_INT(1, h.key_id);
	teardown(&c);
}
