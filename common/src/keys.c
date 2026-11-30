#include "vpn/keys.h"

#include "vpn/error.h"
#include "vpn/protocol.h"

#include <stdlib.h>
#include <string.h>

typedef struct
{
	bool valid;
	uint8_t key_id;
	uint8_t c2s[CRYPTO_KEY_SIZE];
	uint8_t s2c[CRYPTO_KEY_SIZE];
	uint64_t send_counter;
	uint64_t expires_at; /* 0 = no expiry */
	replay_window_t* window;
} keys_slot_t;

struct session_keys
{
	keys_role_t role;
	keys_slot_t slots[2];
	int cur;  /* index of the newest generation */
	int send; /* index of the generation used for sending */
};

/** @brief Zeroizes one slot and resets its replay window. */
static void KEYS_WipeSlot(keys_slot_t* slot);
/** @brief Expands c2s and s2c for key_id from salt and shared into slot. */
static int KEYS_DeriveInto(keys_slot_t* slot, i_crypto_t crypto, const uint8_t* salt,
                           size_t salt_len, const uint8_t* shared, uint8_t key_id);
/** @brief Returns the slot holding key_id, or NULL. */
static keys_slot_t* KEYS_FindSlot(session_keys_t* keys, uint8_t key_id);

static void KEYS_WipeSlot(keys_slot_t* slot)
{
	CRYPTO_Zeroize(slot->c2s, sizeof(slot->c2s));
	CRYPTO_Zeroize(slot->s2c, sizeof(slot->s2c));
	slot->valid = false;
	slot->key_id = 0;
	slot->send_counter = 0;
	slot->expires_at = 0;
	REPLAY_Reset(slot->window);
}

static int KEYS_DeriveInto(keys_slot_t* slot, i_crypto_t crypto, const uint8_t* salt,
                           size_t salt_len, const uint8_t* shared, uint8_t key_id)
{
	static const char c2s_label[] = VPN_LABEL_C2S;
	static const char s2c_label[] = VPN_LABEL_S2C;
	uint8_t prk[CRYPTO_HASH_SIZE];
	uint8_t info[sizeof(c2s_label)];
	int rc = VPN_OK;

	rc = crypto.vtbl->hkdf_extract(crypto.self, prk, salt, salt_len, shared, CRYPTO_KEY_SIZE);
	if (VPN_OK == rc)
	{
		memcpy(info, c2s_label, sizeof(c2s_label) - 1);
		info[sizeof(c2s_label) - 1] = key_id;
		rc = crypto.vtbl->hkdf_expand(crypto.self, slot->c2s, CRYPTO_KEY_SIZE, prk, info,
		                              sizeof(info));
	}
	if (VPN_OK == rc)
	{
		memcpy(info, s2c_label, sizeof(s2c_label) - 1);
		info[sizeof(s2c_label) - 1] = key_id;
		rc = crypto.vtbl->hkdf_expand(crypto.self, slot->s2c, CRYPTO_KEY_SIZE, prk, info,
		                              sizeof(info));
	}
	CRYPTO_Zeroize(prk, sizeof(prk));
	if (VPN_OK != rc)
	{
		KEYS_WipeSlot(slot);
		return VPN_ECRYPTO;
	}
	slot->valid = true;
	slot->key_id = key_id;
	slot->send_counter = 0;
	slot->expires_at = 0;
	REPLAY_Reset(slot->window);
	return VPN_OK;
}

static keys_slot_t* KEYS_FindSlot(session_keys_t* keys, uint8_t key_id)
{
	int i = 0;

	for (i = 0; 2 > i; ++i)
	{
		if (keys->slots[i].valid && key_id == keys->slots[i].key_id)
		{
			return &keys->slots[i];
		}
	}
	return NULL;
}

session_keys_t* KEYS_Create(keys_role_t role)
{
	session_keys_t* keys = NULL;

	if (KEYS_ROLE_CLIENT != role && KEYS_ROLE_SERVER != role)
	{
		return NULL;
	}
	keys = calloc(1, sizeof(*keys));
	if (NULL == keys)
	{
		return NULL;
	}
	keys->role = role;
	keys->slots[0].window = REPLAY_Create();
	keys->slots[1].window = REPLAY_Create();
	if (NULL == keys->slots[0].window || NULL == keys->slots[1].window)
	{
		REPLAY_Destroy(keys->slots[0].window);
		REPLAY_Destroy(keys->slots[1].window);
		free(keys);
		return NULL;
	}
	return keys;
}

void KEYS_Destroy(session_keys_t* keys)
{
	if (NULL == keys)
	{
		return;
	}
	KEYS_Wipe(keys);
	REPLAY_Destroy(keys->slots[0].window);
	REPLAY_Destroy(keys->slots[1].window);
	free(keys);
}

void KEYS_Wipe(session_keys_t* keys)
{
	if (NULL == keys)
	{
		return;
	}
	KEYS_WipeSlot(&keys->slots[0]);
	KEYS_WipeSlot(&keys->slots[1]);
	keys->cur = 0;
	keys->send = 0;
}

int KEYS_DeriveInitial(session_keys_t* keys, i_crypto_t crypto, const uint8_t* shared,
                       const uint8_t* transcript)
{
	if (NULL == keys || NULL == crypto.vtbl || NULL == shared || NULL == transcript)
	{
		return VPN_EINVAL;
	}
	KEYS_Wipe(keys);
	return KEYS_DeriveInto(&keys->slots[0], crypto, transcript, CRYPTO_HASH_SIZE, shared, 0);
}

int KEYS_DeriveRekey(session_keys_t* keys, i_crypto_t crypto, const uint8_t* shared,
                     uint8_t new_key_id, uint64_t now_ms)
{
	uint8_t old[2 * CRYPTO_KEY_SIZE];
	uint8_t salt[CRYPTO_HASH_SIZE];
	keys_slot_t* cur = NULL;
	int next = 0;
	int rc = VPN_OK;

	if (NULL == keys || NULL == crypto.vtbl || NULL == shared)
	{
		return VPN_EINVAL;
	}
	cur = &keys->slots[keys->cur];
	if (!cur->valid || (uint8_t)(cur->key_id + 1) != new_key_id)
	{
		return VPN_EINVAL;
	}
	if (keys->send != keys->cur)
	{
		return VPN_EBUSY;
	}
	memcpy(old, cur->c2s, CRYPTO_KEY_SIZE);
	memcpy(old + CRYPTO_KEY_SIZE, cur->s2c, CRYPTO_KEY_SIZE);
	rc = crypto.vtbl->sha256(crypto.self, salt, old, sizeof(old));
	CRYPTO_Zeroize(old, sizeof(old));
	if (VPN_OK != rc)
	{
		CRYPTO_Zeroize(salt, sizeof(salt));
		return VPN_ECRYPTO;
	}

	next = 1 - keys->cur;
	KEYS_WipeSlot(&keys->slots[next]);
	rc = KEYS_DeriveInto(&keys->slots[next], crypto, salt, sizeof(salt), shared, new_key_id);
	CRYPTO_Zeroize(salt, sizeof(salt));
	if (VPN_OK != rc)
	{
		return rc;
	}
	keys->cur = next;
	if (KEYS_ROLE_CLIENT == keys->role)
	{
		keys->send = next;
		cur->expires_at = now_ms + VPN_KEY_GRACE_MS;
	}
	else
	{
		cur->expires_at = 0;
	}
	return VPN_OK;
}

int KEYS_NextSend(session_keys_t* keys, uint8_t* key_id, const uint8_t** key, uint64_t* counter)
{
	keys_slot_t* slot = NULL;

	if (NULL == keys || NULL == key_id || NULL == key || NULL == counter)
	{
		return VPN_EINVAL;
	}
	slot = &keys->slots[keys->send];
	if (!slot->valid)
	{
		return VPN_EINVAL;
	}
	if (VPN_COUNTER_HARD_LIMIT <= slot->send_counter)
	{
		return VPN_ECLOSED;
	}
	*key_id = slot->key_id;
	*key = (KEYS_ROLE_CLIENT == keys->role) ? slot->c2s : slot->s2c;
	*counter = slot->send_counter++;
	return VPN_OK;
}

int KEYS_RecvKey(session_keys_t* keys, uint8_t key_id, uint64_t now_ms, const uint8_t** key,
                 replay_window_t** window)
{
	keys_slot_t* slot = NULL;

	if (NULL == keys || NULL == key || NULL == window)
	{
		return VPN_ECRYPTO;
	}
	KEYS_Expire(keys, now_ms);
	slot = KEYS_FindSlot(keys, key_id);
	if (NULL == slot)
	{
		return VPN_ECRYPTO;
	}
	*key = (KEYS_ROLE_CLIENT == keys->role) ? slot->s2c : slot->c2s;
	*window = slot->window;
	return VPN_OK;
}

void KEYS_OnValidRecv(session_keys_t* keys, uint8_t key_id, uint64_t now_ms)
{
	keys_slot_t* cur = NULL;

	if (NULL == keys || KEYS_ROLE_SERVER != keys->role || keys->send == keys->cur)
	{
		return;
	}
	cur = &keys->slots[keys->cur];
	if (cur->valid && key_id == cur->key_id)
	{
		keys->slots[keys->send].expires_at = now_ms + VPN_KEY_GRACE_MS;
		keys->send = keys->cur;
	}
}

void KEYS_Expire(session_keys_t* keys, uint64_t now_ms)
{
	keys_slot_t* prev = NULL;

	if (NULL == keys)
	{
		return;
	}
	prev = &keys->slots[1 - keys->cur];
	if (prev->valid && 0 != prev->expires_at && now_ms >= prev->expires_at)
	{
		KEYS_WipeSlot(prev);
	}
}

bool KEYS_HasKeys(const session_keys_t* keys)
{
	return NULL != keys && keys->slots[keys->cur].valid;
}

uint8_t KEYS_CurrentKeyId(const session_keys_t* keys)
{
	return (NULL == keys) ? 0 : keys->slots[keys->cur].key_id;
}

uint8_t KEYS_SendKeyId(const session_keys_t* keys)
{
	return (NULL == keys) ? 0 : keys->slots[keys->send].key_id;
}

bool KEYS_SendSwitchPending(const session_keys_t* keys)
{
	return NULL != keys && keys->send != keys->cur;
}

bool KEYS_NeedsRekey(const session_keys_t* keys)
{
	return NULL != keys && keys->slots[keys->send].valid &&
	       VPN_REKEY_COUNTER_THRESHOLD <= keys->slots[keys->send].send_counter;
}

uint64_t KEYS_SendCounter(const session_keys_t* keys)
{
	return (NULL == keys) ? 0 : keys->slots[keys->send].send_counter;
}

int KEYS_GetKeys(const session_keys_t* keys, uint8_t key_id, const uint8_t** c2s,
                 const uint8_t** s2c)
{
	int i = 0;

	if (NULL == keys || NULL == c2s || NULL == s2c)
	{
		return VPN_EINVAL;
	}
	for (i = 0; 2 > i; ++i)
	{
		if (keys->slots[i].valid && key_id == keys->slots[i].key_id)
		{
			*c2s = keys->slots[i].c2s;
			*s2c = keys->slots[i].s2c;
			return VPN_OK;
		}
	}
	return VPN_EINVAL;
}

void KEYS_TestSetSendCounter(session_keys_t* keys, uint64_t counter)
{
	if (NULL != keys)
	{
		keys->slots[keys->send].send_counter = counter;
	}
}
