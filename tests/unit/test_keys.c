#include "test_main.h"
#include "vpn/error.h"
#include "vpn/keys.h"
#include "vpn/protocol.h"

typedef struct
{
	session_keys_t* client;
	session_keys_t* server;
	i_crypto_t crypto;
} pair_t;

static void fill(uint8_t* p, size_t len, uint8_t v)
{
	size_t i = 0;

	for (i = 0; len > i; ++i)
	{
		p[i] = (uint8_t)(v + i);
	}
}

static int make_pair(pair_t* p)
{
	uint8_t shared[32];
	uint8_t h[32];

	fill(shared, sizeof(shared), 0x11);
	fill(h, sizeof(h), 0x77);
	p->crypto = CRYPTO_CreateSodium();
	p->client = KEYS_Create(KEYS_ROLE_CLIENT);
	p->server = KEYS_Create(KEYS_ROLE_SERVER);
	if (NULL == p->client || NULL == p->server)
	{
		return -1;
	}
	if (VPN_OK != KEYS_DeriveInitial(p->client, p->crypto, shared, h) ||
	    VPN_OK != KEYS_DeriveInitial(p->server, p->crypto, shared, h))
	{
		return -1;
	}
	return 0;
}

static void free_pair(pair_t* p)
{
	KEYS_Destroy(p->client);
	KEYS_Destroy(p->server);
}

static void expected_keys(const uint8_t* salt, size_t salt_len, const uint8_t* shared,
                          uint8_t key_id, uint8_t* c2s, uint8_t* s2c)
{
	uint8_t prk[32];
	uint8_t info[32];
	size_t n = strlen(VPN_LABEL_C2S);

	CRYPTO_HkdfExtract(prk, salt, salt_len, shared, 32);
	memcpy(info, VPN_LABEL_C2S, n);
	info[n] = key_id;
	CRYPTO_HkdfExpand(c2s, 32, prk, info, n + 1);
	memcpy(info, VPN_LABEL_S2C, n);
	info[n] = key_id;
	CRYPTO_HkdfExpand(s2c, 32, prk, info, n + 1);
}

TEST(initial_derivation_matches_spec_and_both_sides)
{
	pair_t p;
	uint8_t shared[32];
	uint8_t h[32];
	uint8_t c2s[32];
	uint8_t s2c[32];
	const uint8_t* kc = NULL;
	const uint8_t* ks = NULL;
	const uint8_t* send = NULL;
	const uint8_t* recv = NULL;
	replay_window_t* w = NULL;
	uint8_t id = 9;
	uint64_t counter = 9;

	ASSERT_EQ_INT(VPN_OK, CRYPTO_Init());
	ASSERT_EQ_INT(0, make_pair(&p));
	fill(shared, sizeof(shared), 0x11);
	fill(h, sizeof(h), 0x77);
	expected_keys(h, 32, shared, 0, c2s, s2c);
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(p.client, 0, &kc, &ks));
	ASSERT_MEM_EQ(c2s, kc, 32);
	ASSERT_MEM_EQ(s2c, ks, 32);
	ASSERT_TRUE(0 != memcmp(c2s, s2c, 32));

	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.client, &id, &send, &counter));
	ASSERT_EQ_INT(0, id);
	ASSERT_MEM_EQ(c2s, send, 32);
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.server, 0, 0, &recv, &w));
	ASSERT_MEM_EQ(c2s, recv, 32);
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.server, &id, &send, &counter));
	ASSERT_MEM_EQ(s2c, send, 32);
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.client, 0, 0, &recv, &w));
	ASSERT_MEM_EQ(s2c, recv, 32);
	ASSERT_EQ_INT(VPN_ECRYPTO, KEYS_RecvKey(p.client, 1, 0, &recv, &w));
	free_pair(&p);
}

TEST(counter_increments)
{
	pair_t p;
	const uint8_t* key = NULL;
	uint8_t id = 0;
	uint64_t counter = 99;
	uint64_t i = 0;

	ASSERT_EQ_INT(0, make_pair(&p));
	for (i = 0; 100 > i; ++i)
	{
		ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.client, &id, &key, &counter));
		ASSERT_EQ_INT(i, counter);
	}
	ASSERT_EQ_INT(100, KEYS_SendCounter(p.client));
	ASSERT_EQ_INT(0, KEYS_SendCounter(p.server));
	free_pair(&p);
}

TEST(rekey_derivation)
{
	pair_t p;
	uint8_t shared2[32];
	uint8_t old[64];
	uint8_t salt[32];
	uint8_t c2s[32];
	uint8_t s2c[32];
	const uint8_t* kc = NULL;
	const uint8_t* ks = NULL;
	const uint8_t* sc = NULL;
	const uint8_t* ss = NULL;

	ASSERT_EQ_INT(0, make_pair(&p));
	fill(shared2, sizeof(shared2), 0xA0);
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(p.client, 0, &kc, &ks));
	memcpy(old, kc, 32);
	memcpy(old + 32, ks, 32);
	p.crypto.vtbl->sha256(p.crypto.self, salt, old, 64);
	expected_keys(salt, 32, shared2, 1, c2s, s2c);

	ASSERT_EQ_INT(VPN_EINVAL, KEYS_DeriveRekey(p.client, p.crypto, shared2, 2, 0));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(p.client, p.crypto, shared2, 1, 1000));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(p.server, p.crypto, shared2, 1, 1000));
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(p.client, 1, &kc, &ks));
	ASSERT_EQ_INT(VPN_OK, KEYS_GetKeys(p.server, 1, &sc, &ss));
	ASSERT_MEM_EQ(c2s, kc, 32);
	ASSERT_MEM_EQ(s2c, ks, 32);
	ASSERT_MEM_EQ(c2s, sc, 32);
	ASSERT_MEM_EQ(s2c, ss, 32);
	ASSERT_EQ_INT(1, KEYS_CurrentKeyId(p.client));
	ASSERT_EQ_INT(1, KEYS_SendKeyId(p.client));
	ASSERT_EQ_INT(0, KEYS_SendCounter(p.client));
	free_pair(&p);
}

TEST(old_key_only_during_grace)
{
	pair_t p;
	uint8_t shared2[32];
	const uint8_t* key = NULL;
	replay_window_t* w = NULL;
	const uint64_t t0 = 50000;

	ASSERT_EQ_INT(0, make_pair(&p));
	fill(shared2, sizeof(shared2), 0x33);
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(p.client, p.crypto, shared2, 1, t0));
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.client, 0, t0, &key, &w));
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.client, 1, t0, &key, &w));
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.client, 0, t0 + VPN_KEY_GRACE_MS - 1, &key, &w));
	ASSERT_EQ_INT(VPN_ECRYPTO, KEYS_RecvKey(p.client, 0, t0 + VPN_KEY_GRACE_MS, &key, &w));
	ASSERT_EQ_INT(VPN_EINVAL, KEYS_GetKeys(p.client, 0, &key, &key));
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.client, 1, t0 + 999999, &key, &w));
	free_pair(&p);
}

TEST(server_send_switch_after_first_new_key_packet)
{
	pair_t p;
	uint8_t shared2[32];
	const uint8_t* key = NULL;
	replay_window_t* w = NULL;
	uint8_t id = 0;
	uint64_t counter = 0;
	const uint64_t t0 = 1000;

	ASSERT_EQ_INT(0, make_pair(&p));
	fill(shared2, sizeof(shared2), 0x44);
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.server, &id, &key, &counter));
	ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(p.server, p.crypto, shared2, 1, t0));
	ASSERT_TRUE(KEYS_SendSwitchPending(p.server));
	/* still sends with the old key, counter continuing */
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.server, &id, &key, &counter));
	ASSERT_EQ_INT(0, id);
	ASSERT_EQ_INT(1, counter);
	/* both keys accepted, the old one without expiry while the switch is pending */
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.server, 0, t0 + 60000, &key, &w));
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.server, 1, t0 + 60000, &key, &w));
	/* a second rekey can't start before the switch */
	ASSERT_EQ_INT(VPN_EBUSY, KEYS_DeriveRekey(p.server, p.crypto, shared2, 2, t0));
	/* a packet under the old key doesn't switch */
	KEYS_OnValidRecv(p.server, 0, t0 + 60000);
	ASSERT_TRUE(KEYS_SendSwitchPending(p.server));
	/* the first packet under the new key does */
	KEYS_OnValidRecv(p.server, 1, t0 + 60000);
	ASSERT_TRUE(!KEYS_SendSwitchPending(p.server));
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.server, &id, &key, &counter));
	ASSERT_EQ_INT(1, id);
	ASSERT_EQ_INT(0, counter);
	/* and starts the grace window of the old key from that moment */
	ASSERT_EQ_INT(VPN_OK, KEYS_RecvKey(p.server, 0, t0 + 60000 + VPN_KEY_GRACE_MS - 1, &key, &w));
	ASSERT_EQ_INT(VPN_ECRYPTO, KEYS_RecvKey(p.server, 0, t0 + 60000 + VPN_KEY_GRACE_MS, &key, &w));
	/* client role ignores OnValidRecv */
	KEYS_OnValidRecv(p.client, 0, t0);
	ASSERT_TRUE(!KEYS_SendSwitchPending(p.client));
	free_pair(&p);
}

TEST(threshold_flags)
{
	pair_t p;
	const uint8_t* key = NULL;
	uint8_t id = 0;
	uint64_t counter = 0;

	ASSERT_EQ_INT(0, make_pair(&p));
	ASSERT_TRUE(!KEYS_NeedsRekey(p.client));
	KEYS_TestSetSendCounter(p.client, VPN_REKEY_COUNTER_THRESHOLD - 1);
	ASSERT_TRUE(!KEYS_NeedsRekey(p.client));
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.client, &id, &key, &counter));
	ASSERT_TRUE(KEYS_NeedsRekey(p.client));
	KEYS_TestSetSendCounter(p.client, VPN_COUNTER_HARD_LIMIT - 1);
	ASSERT_EQ_INT(VPN_OK, KEYS_NextSend(p.client, &id, &key, &counter));
	ASSERT_TRUE(VPN_COUNTER_HARD_LIMIT - 1 == counter);
	ASSERT_EQ_INT(VPN_ECLOSED, KEYS_NextSend(p.client, &id, &key, &counter));
	free_pair(&p);
}

TEST(key_id_wraps_and_wipe)
{
	pair_t p;
	uint8_t shared2[32];
	uint8_t next = 1;
	int i = 0;

	ASSERT_EQ_INT(0, make_pair(&p));
	fill(shared2, sizeof(shared2), 0x55);
	for (i = 0; 300 > i; ++i)
	{
		ASSERT_EQ_INT(VPN_OK, KEYS_DeriveRekey(p.client, p.crypto, shared2, next, 0));
		next = (uint8_t)(next + 1);
	}
	ASSERT_EQ_INT((uint8_t)300, KEYS_CurrentKeyId(p.client));
	KEYS_Wipe(p.client);
	ASSERT_TRUE(!KEYS_HasKeys(p.client));
	ASSERT_EQ_INT(VPN_EINVAL, KEYS_DeriveRekey(p.client, p.crypto, shared2, 1, 0));
	free_pair(&p);
}
