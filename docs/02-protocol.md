# 02 Protocol (normative)

Protocol version **1**. Every multi-byte integer is **big-endian**. Every size is in bytes. ASCII labels are written without a terminating NUL.

## 1. Primitives (libsodium)

| Purpose | Algorithm | libsodium API |
|---|---|---|
| Ephemeral DH | X25519 | `crypto_scalarmult_curve25519`, `crypto_scalarmult_curve25519_base` (random 32-byte secret from `randombytes_buf`) |
| Signatures (host and client keys) | Ed25519 | `crypto_sign_seed_keypair`, `crypto_sign_detached`, `crypto_sign_verify_detached` |
| Hash | SHA-256 | `crypto_hash_sha256` |
| KDF | HKDF-SHA256 (RFC 5869) | Implemented in `common` with `crypto_auth_hmacsha256` (works with libsodium 1.0.18 and later) |
| AEAD | ChaCha20-Poly1305-IETF | `crypto_aead_chacha20poly1305_ietf_encrypt/decrypt` (12-byte nonce, 16-byte tag) |
| Zeroize | | `sodium_memzero` |

Reject an all-zero X25519 shared secret (`crypto_scalarmult` returns -1): treat it as a handshake failure.

## 2. TCP framing

Every TCP frame is a 2-byte length followed by the body:

```
+-----------+----------------------+
| len: u16  | body: len bytes      |
+-----------+----------------------+
```

`1 ≤ len ≤ MAX_FRAME_BODY (4096)`. Any other length is a protocol error: close the connection.

Until the session keys exist, bodies are **handshake messages** (§4). After that, every body is an **encrypted packet** (§5).

## 3. UDP framing

```
+-------------------+---------------------------+
| session_id: u32   | encrypted packet (§5)     |
+-------------------+---------------------------+
```

`session_id` comes from TUN_CONFIG. It isn't part of the AEAD input. A wrong value only causes a lookup miss or an AEAD failure. UDP carries only data frames, plus UDP_PROBE and UDP_PROBE_PONG control frames.

## 4. Handshake (plaintext, over TCP)

### 4.1 ClientHello: body length 75

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type = 0x01 |
| 1 | 2 | version = 1 |
| 3 | 8 | unix_time (client clock, seconds) |
| 11 | 32 | nonce_c (random) |
| 43 | 32 | eph_pub_c (X25519) |

### 4.2 ServerHello: body length 171

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type = 0x02 |
| 1 | 2 | version = 1 |
| 3 | 8 | unix_time (server clock, seconds) |
| 11 | 32 | nonce_s |
| 43 | 32 | eph_pub_s |
| 75 | 32 | server_pub (Ed25519 host key) |
| 107 | 64 | sig_s |

### 4.3 HandshakeReject: body length 3

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type = 0x7F |
| 1 | 2 | error code (§9) |

The server sends HandshakeReject instead of a ServerHello and then closes the connection.

### 4.4 Transcript and signature

```
H     = SHA256( ClientHello body (75 B) || ServerHello body bytes 0..106 (107 B, without sig_s) )
sig_s = Ed25519_Sign( server_secret, "useless-vpn-v1 server hello" || H )
```

### 4.5 Checks

**Server, on ClientHello:**
1. `version == 1`, else reject with `VERSION_UNSUPPORTED`.
2. `|unix_time − server_now| ≤ 10`, else reject with `CLOCK_SKEW`.
3. `nonce_c` hasn't been seen in the last 30 s, else reject with `REPLAYED_HELLO`. Keep a nonce cache with a 30 s TTL.

**Client, on ServerHello:**
1. `version == 1`.
2. `|unix_time − client_now| ≤ 10`.
3. `sig_s` verifies with `server_pub`.
4. Host-key check against known_hosts (`04-config-and-control.md` §3).

Any failure on the client means terminate, not reconnect.

### 4.6 Key derivation

```
shared = X25519(eph_secret_own, eph_pub_peer)            ; 32 B, then zeroize eph_secret
PRK    = HKDF-Extract(salt = H, IKM = shared)            ; zeroize shared after
c2s    = HKDF-Expand(PRK, info = "useless-vpn-v1 c2s" || key_id, L = 32)
s2c    = HKDF-Expand(PRK, info = "useless-vpn-v1 s2c" || key_id, L = 32)   ; key_id = 0x00
```

The client encrypts with c2s and decrypts with s2c. The server does the reverse. Zeroize the PRK after expanding.

### 4.7 Client authentication and address assignment

These are the first two encrypted control messages, and both go over TCP:

1. **Client → server: `CLIENT_AUTH`** with `client_pub(32) || sig(64)`, where `sig = Ed25519_Sign(client_secret, "useless-vpn-v1 client auth" || H)`.
2. **Server checks** that `client_pub` is in authorized_clients and that the signature is valid. If not, it sends `ERROR AUTH_FAILED` followed by `CLOSE`.
3. **Server → client: `TUN_CONFIG`.** The client waits at most `TUN_CONFIG_TIMEOUT` for it.

## 5. Encrypted packet

```
+-------+--------+-------------+--------------+------------------+---------+
| flags | key_id | counter u64 | utc_time u64 | ciphertext (N B) | tag 16B |
+-------+--------+-------------+--------------+------------------+---------+
 \_______________ header 18 B = AAD _________/
```

- **flags:** bit0 `0x01` means TUNNEL (the plaintext is an IPv4 or IPv6 packet, told apart by its version nibble), 0 means CONTROL (the plaintext is a control message, §6). Bits 1–7 must be 0, so drop the packet otherwise.
- **key_id:** the key generation (0 after the handshake, then +1 mod 256 per rekey).
- **counter:** per sender and key, starting at 0 and incremented by 1 for every packet, data and control alike.
- **utc_time:** the sender's Unix seconds. It's informational only (logs, latency stats), never used to accept or reject a packet.
- **nonce (12 B):** `0x00000000 || counter (u64 big-endian)`. It's unique because each direction has its own key.
- **AEAD:** `ciphertext||tag = ChaCha20Poly1305_IETF(key, nonce, AAD = header, plaintext)`.

**Receive order:**
1. Look up the key by key_id (current, or the previous one while its grace window is open). If there's none, drop.
2. Run the replay-window check. If the counter is too old or already seen, drop.
3. Decrypt and verify. On failure, drop and count it.
4. Update the replay window.
5. Dispatch by flags.

**Replay window:** 2048 bits, one per key_id per direction, reset when a key is created.

**Counter limits:** the sender starts a rekey when its counter reaches 2^32. If it ever reaches 2^48, it stops sending on that key and the session reconnects.

## 6. Control messages (plaintext inside encrypted packets with flags = 0)

```
+---------+-----------------+------------------+-------------------+
| type u8 | request_id u32  | payload_len u16  | payload           |
+---------+-----------------+------------------+-------------------+
```

The client picks `request_id` (incrementing, never 0) for requests. Replies echo it. Unsolicited messages use 0. `payload_len` must match the remaining bytes exactly.

**ERROR semantics:**
- An `ERROR` with a **non-zero** request_id is a negative reply to that request only (for example `UDP_REGISTER` refused with `SETTING_REJECTED`). The session continues.
- An `ERROR` with request_id **0** is fatal to the session and is always followed by `CLOSE`.

| Code | Name | Direction | Transport | Payload |
|---|---|---|---|---|
| 0x01 | HEARTBEAT | C→S | TCP | none |
| 0x02 | PONG | S→C | TCP | none |
| 0x03 | CLIENT_AUTH | C→S | TCP | client_pub 32, sig 64 |
| 0x04 | TUN_CONFIG | S→C | TCP | See §6.1 |
| 0x05 | REKEY | C→S | TCP | new_key_id u8, eph_pub 32 |
| 0x06 | REKEY_ACK | S→C | TCP | new_key_id u8, eph_pub 32 |
| 0x07 | SETTINGS_CHANGE | C→S | TCP | key_len u8, key (ASCII, `section.key`), value_len u8, value (ASCII) |
| 0x08 | SETTINGS_ACK | S→C | TCP | none |
| 0x09 | SETTINGS_NACK | S→C | TCP | code u16, text_len u8, text |
| 0x0A | UDP_REGISTER | C→S | TCP | none (the session is known from TCP) |
| 0x0B | UDP_REGISTER_ACK | S→C | TCP | none |
| 0x0C | UDP_PROBE | C→S | **UDP** | probe_nonce u64 |
| 0x0D | UDP_PROBE_PONG | S→C | **UDP** | probe_nonce u64 (echoed) |
| 0x0E | FALLBACK_NOTICE | C→S | TCP | reason u16 |
| 0x0F | ERROR | either | TCP | code u16, text_len u8, text |
| 0x10 | CLOSE | either | TCP | reason u16 |

### 6.1 TUN_CONFIG payload

| Order | Size | Field | Present |
|---|---|---|---|
| 1 | 4 | tun_ip (IPv4) | always |
| 2 | 1 | prefix_len | always |
| 3 | 4 | session_id | always |
| 4 | 1 | features: bit0 = IPv6 assigned, bit1 = DNS pushed, bits 2–7 = 0 | always |
| 5 | 16 | tun_ip6 | only if bit0 |
| 6 | 1 | prefix6_len | only if bit0 |
| 7 | 1 | dns_count (1–3) | only if bit1 |
| 8 | 4 × dns_count | DNS server IPv4 addresses | only if bit1 |

Payload length is `10 + (bit0 ? 17 : 0) + (bit1 ? 1 + 4 × dns_count : 0)`, so the range is 10–40 bytes. Any mismatch is a protocol error.

**Client use of pushed DNS:** if the client's own `tunnel.dns_servers` is empty, it uses the pushed list. If it's set, the client's list wins. If neither exists, system DNS is left unchanged.

An unknown type, or a payload of the wrong size, is a protocol error: send `ERROR PROTOCOL_ERROR`, then `CLOSE`, then reconnect.

## 7. Rekey

1. The client generates a new ephemeral pair and sends `REKEY(new_key_id = key_id + 1, eph_pub_c)` under the old key. Only one rekey can be in flight.
2. The server computes the new keys, sends `REKEY_ACK(new_key_id, eph_pub_s)` under the **old** key, switches its send key to the new one and keeps the old receive key for `KEY_GRACE`.
3. The client receives REKEY_ACK, computes the new keys, switches its send key and keeps the old receive key for `KEY_GRACE`.
4. New keys:
   ```
   shared = X25519(...)
   salt   = SHA256(old_c2s || old_s2c)
   PRK    = HKDF-Extract(salt, shared)
   c2s    = HKDF-Expand(PRK, "useless-vpn-v1 c2s" || new_key_id, 32)
   s2c    = HKDF-Expand(PRK, "useless-vpn-v1 s2c" || new_key_id, 32)
   ```
   Counters for the new key start at 0. Zeroize the old keys when the grace window ends.
5. If no REKEY_ACK arrives within `REKEY_TIMEOUT`, the connection is lost and the client reconnects.

## 8. Heartbeat, UDP and settings rules

- **Heartbeat:** every `heartbeat_interval_s` (default 10) the client sends HEARTBEAT over TCP. After 3 consecutive missing PONGs, the connection is lost.
- **UDP mode:** at every heartbeat tick, the client also sends UDP_PROBE. After 3 consecutive missing UDP_PROBE_PONGs, it falls back to TCP and sends FALLBACK_NOTICE.
- **UDP switch:**
  1. SETTINGS_CHANGE `tunnel.udp_enabled=true`, then SETTINGS_ACK.
  2. UDP_REGISTER, then UDP_REGISTER_ACK.
  3. UDP_PROBE, then a pong within `UDP_PROBE_TIMEOUT`.
  4. The client switches its data to UDP. Any failure means TCP plus FALLBACK_NOTICE.
- **The server sends data** on the transport it last received data on from that client, so it follows the client's switch automatically.
- **Server idle timeout:** a session with no valid packet for `3 × heartbeat_interval_s + 10` seconds (40 s at the default) is ended with `CLOSE TIMEOUT` (best effort). The interval is the one negotiated for that session.
- **Settings the server accepts:**

  | Setting | Accepted values |
  |---|---|
  | `tunnel.udp_enabled` | `true`, `false` |
  | `tunnel.mtu` | 576–1500 |
  | `tunnel.heartbeat_interval_s` | 5–60 |
  | `tunnel.rekey_interval_s` | 60–3600 |

  Anything else gets SETTINGS_NACK with `SETTING_UNKNOWN` or `SETTING_REJECTED`.

## 9. Error and close codes (u16)

| Code | Name |
|---|---|
| 0x0000 | NORMAL (CLOSE only) |
| 0x0001 | VERSION_UNSUPPORTED |
| 0x0002 | CLOCK_SKEW |
| 0x0003 | REPLAYED_HELLO |
| 0x0004 | AUTH_FAILED |
| 0x0005 | NO_ADDRESS |
| 0x0006 | PROTOCOL_ERROR |
| 0x0007 | SETTING_REJECTED |
| 0x0008 | SETTING_UNKNOWN |
| 0x0009 | REKEY_FAILED |
| 0x000A | SHUTDOWN |
| 0x000B | TIMEOUT |
| 0x000C | SERVER_BUSY |
| 0x000D | INTERNAL |
| 0x000E | REVOKED: the key was removed or the session was kicked by the server admin (sent as ERROR request_id 0, then CLOSE) |

## 10. Constants

| Name | Value |
|---|---|
| PROTOCOL_VERSION | 1 |
| DEFAULT_TCP_PORT / DEFAULT_UDP_PORT | 443 / 52550 |
| MAX_FRAME_BODY | 4096 |
| HEADER_SIZE / TAG_SIZE / UDP_PREFIX_SIZE | 18 / 16 / 4 |
| DEFAULT_MTU | 1400 |
| CLOCK_SKEW_MAX | 10 s |
| HELLO_NONCE_CACHE_TTL | 30 s |
| CONNECT_TIMEOUT / HANDSHAKE_TIMEOUT / TUN_CONFIG_TIMEOUT | 10 s / 10 s / 10 s |
| HEARTBEAT_INTERVAL (default) / HEARTBEAT_MISS_LIMIT | 10 s / 3 |
| UDP_PROBE_TIMEOUT / UDP_PROBE_MISS_LIMIT | 3 s / 3 |
| REKEY_INTERVAL (default) / REKEY_TIMEOUT / KEY_GRACE | 300 s / 10 s / 10 s |
| REKEY_COUNTER_THRESHOLD / COUNTER_HARD_LIMIT | 2^32 / 2^48 |
| SETTINGS_ACK_TIMEOUT | 5 s |
| SERVER_IDLE_TIMEOUT | 3 × heartbeat + 10 s |
| IP_LEASE | 5 min (server config `lease_minutes`) |
| HANDSHAKES_IN_PROGRESS / HANDSHAKES_PER_IP | 16 / 5 per 10 s (server config) |
| REPLAY_WINDOW | 2048 packets |
| TCP_FAIL_LIMIT | 10 failed decrypts within 10 s |
| BACKOFF_INITIAL / BACKOFF_MAX | 1 s / 60 s (doubling) |
| TCP_HIGH_WATER | 1 MiB of queued TCP writes, above which data frames are dropped |
| SEND_BATCH | up to 64 packets read from tun0 per readable event |
