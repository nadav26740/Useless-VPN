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

No nonce cache is kept. A replayed ClientHello can't complete, because the server's fresh `nonce_s` and `eph_pub_s` go into H, and the client must sign H in CLIENT_AUTH.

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
+-------+--------+-------------+------------------+---------+
| flags | key_id | counter u64 | ciphertext (N B) | tag 16B |
+-------+--------+-------------+------------------+---------+
 \______ header 10 B = AAD ___/
```

- **flags:** bit0 `0x01` means TUNNEL (the plaintext is an IPv4 or IPv6 packet, told apart by its version nibble), 0 means CONTROL (the plaintext is a control message, §6). Bits 1–7 must be 0, so drop the packet otherwise.
- **key_id:** the key generation (0 after the handshake, then +1 mod 256 per rekey). **The receiver selects the key by key_id alone:** the current key, or the previous one while its grace window is open. No clock is involved, so latency or clock differences can't select the wrong key.
- **counter:** per sender and key, starting at 0 and incremented by 1 for every packet, data and control alike. Each program has a single network thread, so this is a plain counter, not an atomic.
- **nonce (12 B):** `0x00000000 || counter (u64 big-endian)`. It's unique because each direction has its own key.
- **AEAD:** `ciphertext||tag = ChaCha20Poly1305_IETF(key, nonce, AAD = header, plaintext)`, encrypted and decrypted **in place** in the pool buffer (libsodium allows the input and output to overlap).

**Receive order:**
1. Look up the key by key_id. If there's none, drop.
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
- An `ERROR` with a **non-zero** request_id is a negative reply to that request only (for example `UDP_REGISTER` refused with `UDP_UNAVAILABLE`). The session continues.
- An `ERROR` with request_id **0** is fatal to the session and is always followed by `CLOSE`.

| Code | Name | Direction | Transport | Payload |
|---|---|---|---|---|
| 0x01 | HEARTBEAT | C→S | TCP | none |
| 0x02 | PONG | S→C | TCP | none |
| 0x03 | CLIENT_AUTH | C→S | TCP | client_pub 32, sig 64 |
| 0x04 | TUN_CONFIG | S→C | TCP | See §6.1 |
| 0x05 | REKEY | C→S | TCP | new_key_id u8, eph_pub 32 |
| 0x06 | REKEY_ACK | S→C | TCP | new_key_id u8, eph_pub 32 |
| 0x07 | UDP_REGISTER | C→S | TCP | none (the session is known from TCP) |
| 0x08 | UDP_REGISTER_ACK | S→C | TCP | none |
| 0x09 | UDP_PROBE | C→S | **UDP** | probe_nonce u64 |
| 0x0A | UDP_PROBE_PONG | S→C | **UDP** | probe_nonce u64 (echoed) |
| 0x0B | FALLBACK_NOTICE | C→S | TCP | reason u16 |
| 0x0C | ERROR | either | TCP | code u16, text_len u8, text |
| 0x0D | CLOSE | either | TCP | reason u16 |

There are 13 types. Any other type is a protocol error.

### 6.1 TUN_CONFIG payload

| Order | Size | Field | Present |
|---|---|---|---|
| 1 | 4 | tun_ip (IPv4) | always |
| 2 | 1 | prefix_len (always 24, see `09` §4) | always |
| 3 | 4 | session_id | always |
| 4 | 2 | mtu: the tun0 MTU the client must use (576–1500) | always |
| 5 | 1 | features: bit0 = IPv6 assigned, bit1 = DNS pushed, bits 2–7 = 0 | always |
| 6 | 16 | tun_ip6 | only if bit0 |
| 7 | 1 | prefix6_len | only if bit0 |
| 8 | 1 | dns_count (1–3) | only if bit1 |
| 9 | 4 × dns_count | DNS server IPv4 addresses | only if bit1 |

Payload length is `12 + (bit0 ? 17 : 0) + (bit1 ? 1 + 4 × dns_count : 0)`, so the range is 12–42 bytes. Any mismatch is a protocol error.

**Client use of pushed DNS:** if the client's own `tunnel.dns_servers` is empty, it uses the pushed list. If it's set, the client's list wins. If neither exists, system DNS is left unchanged.

**MTU:** the server decides it (`server.conf` `mtu`). The client has no MTU setting.

An unknown type, or a payload of the wrong size, is a protocol error: send `ERROR PROTOCOL_ERROR`, then `CLOSE`, then reconnect.

## 7. Rekey

1. The client generates a new ephemeral pair and sends `REKEY(new_key_id = key_id + 1, eph_pub_c)` under the old key. Only one rekey can be in flight.
2. The server computes the new keys and sends `REKEY_ACK(new_key_id, eph_pub_s)` under the **old** key. From now on it accepts both keys for receiving, but **keeps sending with the old key until the first valid packet from the client arrives under new_key_id**. Then it switches its send key and starts the `KEY_GRACE` timer for the old receive key. This prevents a race where UDP data under the new key overtakes the REKEY_ACK sent over TCP.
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
6. The client chooses its rekey interval locally (`tunnel.rekey_interval_s`). The server never needs to know it.

## 8. Liveness and UDP rules

- **Passive liveness, per channel.** Any valid packet received on a channel proves that channel is alive.
  - **TCP channel:** if the client has received nothing valid on TCP for `QUIET` (10 s), it sends HEARTBEAT. If nothing arrives for `DEAD` (30 s), the connection is lost and the client reconnects.
  - **UDP channel (UDP mode only):** if the client has received nothing valid on UDP for `QUIET`, it sends UDP_PROBE. If nothing arrives for `DEAD`, it falls back to TCP and sends FALLBACK_NOTICE.
  - While traffic flows in both directions, no HEARTBEAT or UDP_PROBE is sent at all.
- **The server** answers HEARTBEAT with PONG and UDP_PROBE with UDP_PROBE_PONG. It ends a session after `SERVER_IDLE` (40 s) without any valid packet, with `CLOSE TIMEOUT` sent as best effort.
- **Turning UDP on** (at connect when `tunnel.udp_enabled = true`, or later with `set tunnel.udp_enabled true`). This is the server confirmation for the only setting that affects the server:
  1. UDP_REGISTER over TCP. The server answers UDP_REGISTER_ACK, or `ERROR UDP_UNAVAILABLE` with the same request_id.
  2. UDP_PROBE over UDP, then a pong within `UDP_PROBE_TIMEOUT`.
  3. The client switches its data to UDP. Any failure means TCP plus FALLBACK_NOTICE, and the setting is reported as rejected.
- **Turning UDP off:** the client sends FALLBACK_NOTICE(reason 0) and moves data to TCP.
- **The server sends data** on the transport it last received data on from that client, so it follows every switch automatically.

## 9. Error and close codes (u16)

| Code | Name |
|---|---|
| 0x0000 | NORMAL (CLOSE only) |
| 0x0001 | VERSION_UNSUPPORTED |
| 0x0002 | CLOCK_SKEW |
| 0x0003 | AUTH_FAILED |
| 0x0004 | NO_ADDRESS |
| 0x0005 | PROTOCOL_ERROR |
| 0x0006 | UDP_UNAVAILABLE (non-fatal reply to UDP_REGISTER) |
| 0x0007 | REKEY_FAILED |
| 0x0008 | SHUTDOWN |
| 0x0009 | TIMEOUT |
| 0x000A | SERVER_BUSY |
| 0x000B | INTERNAL |
| 0x000C | REVOKED: the key was removed or the session was kicked by the server admin (sent as ERROR request_id 0, then CLOSE) |

## 10. Constants

| Name | Value |
|---|---|
| PROTOCOL_VERSION | 1 |
| DEFAULT_TCP_PORT / DEFAULT_UDP_PORT | 443 / 52550 |
| MAX_FRAME_BODY | 4096 |
| HEADER_SIZE / TAG_SIZE / UDP_PREFIX_SIZE | 10 / 16 / 4 |
| DEFAULT_MTU (server config) | 1400 |
| CLOCK_SKEW_MAX | 10 s |
| CONNECT_TIMEOUT / HANDSHAKE_TIMEOUT / TUN_CONFIG_TIMEOUT | 10 s / 10 s / 10 s |
| QUIET / DEAD (client, per channel) | 10 s / 30 s |
| SERVER_IDLE | 40 s |
| UDP_PROBE_TIMEOUT / UDP_SWITCH_TIMEOUT | 3 s / 5 s |
| REKEY_INTERVAL (client default) / REKEY_TIMEOUT / KEY_GRACE | 300 s / 10 s / 10 s |
| REKEY_COUNTER_THRESHOLD / COUNTER_HARD_LIMIT | 2^32 / 2^48 |
| IP_LEASE | 5 min (server config `lease_minutes`) |
| HANDSHAKES_IN_PROGRESS / HANDSHAKES_PER_IP | 16 / 5 per 10 s (server config) |
| REPLAY_WINDOW | 2048 packets |
| TCP_FAIL_LIMIT | 10 failed decrypts within 10 s |
| BACKOFF_INITIAL / BACKOFF_MAX | 1 s / 60 s (doubling) |
| TCP_HIGH_WATER | 1 MiB of queued TCP writes, above which data frames are dropped |
| IO_BATCH | up to 64 packets per TUN read burst, per TCP `uv_write` (writev) and per UDP `recvmmsg`/`sendmmsg` |
