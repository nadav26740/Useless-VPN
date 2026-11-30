/**
 * @file keys.h
 * @brief SessionKeys (prefix KEYS_): the per-direction keys of a session, key generations,
 *        counters, rekey derivation and the grace window (SRD/docs/02-protocol.md §4.6, §5, §7).
 *
 * Two key slots exist: the newest generation and the previous one. Each slot holds the c2s and
 * s2c keys, the send counter and the receive replay window of that generation.
 *
 * Roles: the client sends with c2s and receives with s2c; the server does the reverse.
 * After a rekey the client switches its send key immediately and keeps the old receive key for
 * KEY_GRACE. The server accepts both keys but keeps sending with the old one until the first
 * valid packet under the new key_id (KEYS_OnValidRecv); only then it switches and starts the grace
 * timer for the old key.
 *
 * Time is passed in by the caller as a monotonic millisecond clock, so tests can inject it.
 * Single-threaded: owned by the network thread.
 */
#ifndef VPN_KEYS_H
#define VPN_KEYS_H

#include "vpn/crypto.h"
#include "vpn/replay.h"

#include <stdbool.h>
#include <stdint.h>

typedef enum
{
	KEYS_ROLE_CLIENT = 0,
	KEYS_ROLE_SERVER = 1
} keys_role_t;

typedef struct session_keys session_keys_t;

/**
 * @brief Creates an empty key set (no keys yet).
 * @param role Client or server: decides which key is used to send.
 * @return The key set, or NULL on a bad role or out of memory.
 */
session_keys_t* KEYS_Create(keys_role_t role);

/** @brief Zeroizes and destroys a key set. @param keys Key set; NULL is ignored. */
void KEYS_Destroy(session_keys_t* keys);

/** @brief Zeroizes every key and returns to the empty state. @param keys Key set. */
void KEYS_Wipe(session_keys_t* keys);

/**
 * @brief Installs generation 0 from the handshake (§4.6):
 *        PRK = HKDF-Extract(salt = H, IKM = shared), c2s/s2c = HKDF-Expand(PRK, label || 0x00, 32).
 *        Any previous keys are wiped first. The PRK is zeroized; the caller zeroizes shared.
 * @param keys Key set.
 * @param crypto Crypto implementation.
 * @param shared X25519 shared secret, 32 bytes.
 * @param transcript Transcript hash H, 32 bytes.
 * @return VPN_OK, VPN_EINVAL for NULL arguments, VPN_ECRYPTO if the KDF fails.
 */
int KEYS_DeriveInitial(session_keys_t* keys, i_crypto_t crypto, const uint8_t* shared,
                       const uint8_t* transcript);

/**
 * @brief Installs generation new_key_id from a rekey DH (§7): salt = SHA256(old_c2s || old_s2c)
 *        of the newest generation, then the same Extract/Expand as the handshake.
 *        Client: the send key switches now and the old receive key expires at now_ms + KEY_GRACE.
 *        Server: both receive keys are accepted; the send key switches on the first valid packet
 *        under new_key_id (see KEYS_OnValidRecv). An older previous generation is wiped.
 * @param keys Key set.
 * @param crypto Crypto implementation.
 * @param shared X25519 shared secret of the rekey, 32 bytes.
 * @param new_key_id Must be the current key_id + 1 (mod 256).
 * @param now_ms Monotonic time in milliseconds.
 * @return VPN_OK; VPN_EINVAL for NULL arguments, no keys yet or a wrong new_key_id; VPN_EBUSY on a
 *         server whose previous send switch hasn't happened yet; VPN_ECRYPTO if the KDF fails.
 */
int KEYS_DeriveRekey(session_keys_t* keys, i_crypto_t crypto, const uint8_t* shared,
                     uint8_t new_key_id, uint64_t now_ms);

/**
 * @brief Reserves the next send counter of the current send key.
 * @param keys Key set.
 * @param key_id Receives the key_id to put in the header.
 * @param key Receives a pointer to the 32-byte send key (valid until the next rekey or wipe).
 * @param counter Receives the counter for this packet.
 * @return VPN_OK; VPN_EINVAL when there are no keys; VPN_ECLOSED when the counter reached
 *         COUNTER_HARD_LIMIT (stop sending, reconnect).
 */
int KEYS_NextSend(session_keys_t* keys, uint8_t* key_id, const uint8_t** key, uint64_t* counter);

/**
 * @brief Selects the receive key and replay window for a key_id. The previous key is returned
 *        only while its grace window is open; once it has expired it is zeroized.
 * @param keys Key set.
 * @param key_id key_id from the packet header.
 * @param now_ms Monotonic time in milliseconds.
 * @param key Receives a pointer to the 32-byte receive key.
 * @param window Receives the replay window of that generation.
 * @return VPN_OK, or VPN_ECRYPTO when no usable key has this key_id.
 */
int KEYS_RecvKey(session_keys_t* keys, uint8_t key_id, uint64_t now_ms, const uint8_t** key,
                 replay_window_t** window);

/**
 * @brief Reports a packet that passed the AEAD check. On a server with a pending send switch, a
 *        packet under the newest key_id switches the send key and starts the grace window of
 *        the old key. Does nothing on a client.
 * @param keys Key set.
 * @param key_id key_id of the valid packet.
 * @param now_ms Monotonic time in milliseconds.
 */
void KEYS_OnValidRecv(session_keys_t* keys, uint8_t key_id, uint64_t now_ms);

/**
 * @brief Zeroizes the previous generation when its grace window has ended.
 * @param keys Key set.
 * @param now_ms Monotonic time in milliseconds.
 */
void KEYS_Expire(session_keys_t* keys, uint64_t now_ms);

/** @brief True when keys are installed. @param keys Key set. @return Installed. */
bool KEYS_HasKeys(const session_keys_t* keys);

/** @brief key_id of the newest generation. @param keys Key set. @return key_id (0 when empty). */
uint8_t KEYS_CurrentKeyId(const session_keys_t* keys);

/** @brief key_id used for sending. @param keys Key set. @return key_id (0 when empty). */
uint8_t KEYS_SendKeyId(const session_keys_t* keys);

/** @brief True on a server that still sends with the old key after a rekey. @param keys Key set. */
bool KEYS_SendSwitchPending(const session_keys_t* keys);

/** @brief True when the send counter reached REKEY_COUNTER_THRESHOLD. @param keys Key set. */
bool KEYS_NeedsRekey(const session_keys_t* keys);

/** @brief The next send counter value. @param keys Key set. @return Counter (0 when empty). */
uint64_t KEYS_SendCounter(const session_keys_t* keys);

/**
 * @brief Gives read access to the raw keys of a generation, for tests and for the rekey salt.
 *        Never log the result.
 * @param keys Key set.
 * @param key_id Generation.
 * @param c2s Receives the c2s key pointer.
 * @param s2c Receives the s2c key pointer.
 * @return VPN_OK, or VPN_EINVAL when that generation isn't installed.
 */
int KEYS_GetKeys(const session_keys_t* keys, uint8_t key_id, const uint8_t** c2s,
                 const uint8_t** s2c);

/**
 * @brief Test hook: sets the send counter of the current send key (to reach the thresholds).
 * @param keys Key set.
 * @param counter New counter value.
 */
void KEYS_TestSetSendCounter(session_keys_t* keys, uint64_t counter);

#endif /* VPN_KEYS_H */
