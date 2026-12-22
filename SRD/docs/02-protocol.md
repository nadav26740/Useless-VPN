# 02 Protocol (normative)

Protocol versions **3** and **2**. ALPN picks one per connection (§4.1). Everything here holds for both, except where a version is named. Version 2 is what v0.5.0 speaks, and it never changes.

Every multi-byte integer is **big-endian**. Every size is in bytes. ASCII labels are written without a terminating NUL.

There are two channels:
- **TCP** carries one TLS 1.3 connection: login, control messages and, in TCP mode, IP packets.
- **UDP** carries IP packets in our own encrypted packet format (§5). Its keys come from the TLS connection.

## 1. Primitives (OpenSSL ≥ 3.0, `vpn/crypto.hpp`)

| Purpose | Algorithm |
|---|---|
| Host and client keys | Ed25519, stored as 32-byte seeds |
| Login and TCP encryption | TLS 1.3, key exchange X25519MLKEM768 (RFC 10024, needs OpenSSL ≥ 3.5) or X25519 (§4.1) |
| UDP packet encryption | AES-256-GCM (12-byte nonce, 16-byte tag) |
| UDP rekey | X25519, fresh keys every time. An all-zero shared secret is a failure |
| Key derivation | HKDF-SHA256 (RFC 5869) |
| Wiping secrets | `SecretBytes`, `wipe()` (`vpn/secret.hpp`) |

## 2. Frames inside TLS

```
+-----------+----------+------------------------+
| len: u16  | type: u8 | content: len - 1 bytes |
+-----------+----------+------------------------+
```

- `1 ≤ len ≤ MAX_FRAME_BODY (4096)`. `len` counts the type byte.
- **type 0:** control message (§6). **type 1:** one IPv4 or IPv6 packet.
- Any other length or type is a protocol error: close the connection.
- A frame can be split over several TLS records, and a record can hold several frames.

## 3. UDP datagrams

```
+-------------------+---------------------------+
| session_id: u32   | encrypted packet (§5)     |
+-------------------+---------------------------+
```

`session_id = random 16 bits | worker 8 bits | slot 8 bits`. It comes from TUN_CONFIG (version 2) or WELCOME (version 3). The server's kernel filter reads the worker byte (offset 2) to pick the right thread. It isn't part of the AEAD input: a wrong value only causes a lookup miss or a decryption failure.

UDP carries IP packets, UDP_PROBE and UDP_PROBE_PONG, and nothing else.

## 4. Login

### 4.1 TLS settings (both sides)
- TLS 1.3 only. Both sides require ALPN.
- **Protocol version:** the client offers `useless-vpn/3` and `useless-vpn/2`, in that order. The server picks the newest one it also knows. A v0.5.0 peer knows only `/2`, so the connection is version 2 and works as it always did. ALPN is part of the TLS transcript, so an attacker who changes the list breaks the handshake.
- **Key exchange:** the setting `post_quantum` (`04` §2, `10` §1) of each side gives the groups it allows:

  | Mode | Groups, best first | Client key shares |
  |---|---|---|
  | `optional` (default) | X25519MLKEM768, X25519 | both, so either choice needs no extra round trip |
  | `required` | X25519MLKEM768 | that one |
  | `off` | X25519 | that one |

  The server prefers X25519MLKEM768 whenever both sides allow it, also when the client lists X25519 first. In OpenSSL's group list that takes a `/` between the two, not a `:`. Without a common group the handshake fails. The group is independent of the protocol version.
- The groups are always listed by name, never with OpenSSL's `DEFAULT` keyword (CVE-2026-2673). With an OpenSSL that has no ML-KEM, `optional` means X25519 only, with a warning in the log, and `required` stops the program at startup.
- After a failed handshake the client never tries again with weaker settings. That would let an attacker who blocks packets choose the key exchange.
- No session tickets, no resumption, no 0-RTT.
- Each side presents exactly one self-signed Ed25519 certificate, made in memory at startup from its seed file. Only the key in it matters. Names and dates are ignored.
- Normal chain checking is replaced with `SSL_CTX_set_cert_verify_callback`, which requires exactly one Ed25519 certificate. Both sides use `SSL_VERIFY_PEER`. The server adds `SSL_VERIFY_FAIL_IF_NO_PEER_CERT`. TLS itself proves that the peer owns the key.

### 4.2 Host-key check (client, inside the verify callback)

The client has not sent its own certificate yet, so an unverified server never learns who the client is.

| known_hosts entry for the server IP | Action |
|---|---|
| Same key | Continue |
| Different key | Fail: `HOST KEY CHANGED`, fatal |
| None | Fail the handshake and disconnect, ask the user, then save the key and reconnect |

### 4.3 Client check (server, after the handshake)

Version 2. Version 3 replaces the last step with §4.6.

The server looks the client's key up in authorized_clients. If it isn't there, it sends `ERROR AUTH_FAILED`, then `CLOSE`. Otherwise it assigns an address and sends `TUN_CONFIG`.

**In TLS 1.3 the client finishes its handshake before the server has checked the client. The client counts as connected only once TUN_CONFIG or WELCOME arrives.**

### 4.4 Fatal or retry (client)

| Before TUN_CONFIG or WELCOME | Action |
|---|---|
| Wrong host key, fingerprint rejected by the user, `AUTH_FAILED` | Fatal: terminate |
| TCP failure, EOF, reset, TLS error, timeout, any other ERROR (also UNSUPPORTED) or CLOSE | Reconnect with backoff, and keep the kill switch on |

A busy server closes the TCP connection before TLS starts.

### 4.5 First UDP keys

```
PRK = TLS exporter(label "EXPORTER-useless-vpn-v2 udp", no context, 32 B)
c2s = HKDF-Expand(PRK, "useless-vpn-v2 c2s" || key_id, 32)
s2c = HKDF-Expand(PRK, "useless-vpn-v2 s2c" || key_id, 32)      ; key_id = 0x00
```

**Derive these exactly once per TLS connection, at login.** The exporter always returns the same value for a connection, so deriving again would repeat nonces under the same key and break the encryption. Keys and counters survive turning UDP off and on.

The client encrypts with c2s and decrypts with s2c. The server does the reverse. Version 3 uses the same labels: the exporter value already differs per connection.

### 4.6 Session start in version 3

1. The client sends HELLO as its first frame, right after its last handshake message. This adds no round trip.
2. The server looks the client's key up first (§4.3). An unknown key gets `AUTH_FAILED`, and its HELLO is never parsed.
3. The server reads HELLO, makes its choices, assigns an address and sends WELCOME. HELLO must arrive within the server's `HANDSHAKE_TIMEOUT`, counted from the TCP accept. Until then the connection holds its handshake slot.
4. The client checks WELCOME. It is then connected, exactly as after TUN_CONFIG.

Both messages have request_id 0. Before HELLO, or before WELCOME, any other message except ERROR and CLOSE is a protocol error, and so is a data frame. A second HELLO or WELCOME is a protocol error too. TUN_CONFIG doesn't exist in version 3.

**The payload of both is a list of fields, in any order:**

```
+---------+-------------+------------------+
| id: u16 | length: u16 | value (length B) |
+---------+-------------+------------------+
 id = critical bit 0x8000 | number (0x0001-0x7FFF)
```

| Case | Receiver |
|---|---|
| Unknown number, critical bit 0 | Ignores the field |
| Unknown number, critical bit 1 | `ERROR UNSUPPORTED` with the number in the text, then `CLOSE` |
| Known number | Uses it, whatever the critical bit says |
| Same number twice, a field that runs past the payload, a wrong size or value for a known field, a required field missing | Protocol error |

The receiver checks the structure of the whole payload first, then unknown critical fields, then the known fields.

**HELLO (client → server):**

| Number | Field | Value | Required |
|---|---|---|---|
| 0x0001 | software_version | 1–32 characters from `[0-9A-Za-z.+-]`, e.g. `0.9.6` | no |
| 0x0002 | features | u64, one bit per optional feature the client has. None is defined yet | yes |
| 0x0003 | udp_ciphers | u8 list, 1–32 entries, best first. 1 = AES-256-GCM (§5) | yes |
| 0x0004 | rekey_methods | u8 list, 1–32 entries, best first. 1 = X25519 (§7). 2 is reserved for X25519 with ML-KEM-768 | yes |
| 0x0005 | max_frame_body | u16, the largest frame body the sender accepts, at least 4096. Missing means 4096 | no |

**WELCOME (server → client):**

| Number | Field | Value | Required |
|---|---|---|---|
| 0x0001 | software_version | as in HELLO | no |
| 0x0002 | features | u64, the features in use: only bits the client offered | yes |
| 0x0003 | udp_cipher | u8, one entry of the client's list | yes |
| 0x0004 | rekey_method | u8, one entry of the client's list | yes |
| 0x0005 | max_frame_body | as in HELLO | no |
| 0x0010 | session_id | u32 | yes |
| 0x0011 | tun_ip4 | IPv4 address (4 B), prefix_len u8 (always 24) | yes |
| 0x0012 | mtu | u16, 576–1500 | yes |
| 0x0013 | tun_ip6 | IPv6 address (16 B), prefix_len u8 (1–128) | no |
| 0x0014 | dns4 | 1–3 IPv4 addresses, 4 B each | no |

**Choosing:** the client offers and the server decides. The server ignores feature bits and list entries it doesn't know. If a list has no entry in common, it sends `ERROR UNSUPPORTED`, then `CLOSE`. The client treats a choice it didn't offer as a protocol error.

**software_version is only for logs and `status`.** No program may change its behaviour because of it. Behaviour depends only on the fields.

**Reserved values (the GREASE idea of RFC 8701):** field numbers 0x7A00–0x7AFF and list entries 0xF0–0xFF are never given a meaning. Every HELLO and WELCOME carries one field with a random number from that range, critical bit 0 and 0–16 random bytes. Every list in HELLO has one such entry at a random position. A program that fails to ignore unknown values is then noticed in its first test, not years later.

### 4.7 Changing the protocol later

- **Something new** gets a feature bit, a list entry or a new field, and is used only after both sides agreed on it in HELLO and WELCOME. A field the receiver must understand is sent with the critical bit.
- **An existing field never changes** its size or meaning. A changed one is a new field.
- **A new ALPN version** is only for changes that can't be made that way.
- **Never changed, in any version:** the frame layout (§2), the UDP datagram and packet layout (§3, §5), the header of control messages, the formats of ERROR and CLOSE (§6), and the field format of §4.6.
- Dropping version 2 needs the owner's approval.

## 5. Encrypted UDP packet

```
+-------+--------+-------------+------------------+---------+
| flags | key_id | counter u64 | ciphertext (N B) | tag 16B |
+-------+--------+-------------+------------------+---------+
 \______ header 10 B = AAD ___/
```

- **flags:** bit0 `0x01` means TUNNEL (the plaintext is an IP packet), 0 means CONTROL (§6). Bits 1–7 must be 0, so drop the packet otherwise.
- **key_id:** the key generation (0 after login, then +1 mod 256 per rekey). The receiver selects the key by key_id alone: the current key, or the previous one while it is still accepted.
- **counter:** per sender and key, starting at 0 and incremented by 1 for every packet. TCP traffic doesn't use it, so a delayed TCP message can never be rejected as too old.
- **nonce (12 B):** `0x00000000 || counter`. It's unique because each direction has its own key.
- **AEAD:** AES-256-GCM with AAD = header, in place in the pool buffer.

**Receive order:**
1. Look up the key by key_id. If there's none, drop.
2. Check the replay window. If the counter is too old or already seen, drop.
3. Decrypt and verify. On failure, drop and count it.
4. Update the replay window.
5. Dispatch by flags.

**Replay window:** 2048 packets, one per key and direction.

**Counter limits (AES-GCM, RFC 9001 B.1):** rekey at 2^27 packets. At 2^28, stop sending on that key and reconnect. Only the client can start a rekey, so it also rekeys when the highest counter it has **received** reaches 2^27.

## 6. Control messages

```
+---------+-----------------+------------------+-------------------+
| type u8 | request_id u32  | payload_len u16  | payload           |
+---------+-----------------+------------------+-------------------+
```

The client picks `request_id` (incrementing, never 0) for requests. Replies echo it. Unsolicited messages use 0. `payload_len` must match the remaining bytes exactly.

**ERROR semantics:**
- An `ERROR` with a **non-zero** request_id refuses only that request. The session continues.
- An `ERROR` with request_id **0** is fatal to the session and is always followed by `CLOSE`.

| Code | Name | Direction | Channel | Payload |
|---|---|---|---|---|
| 0x01 | HEARTBEAT | C→S | TCP | none |
| 0x02 | PONG | S→C | TCP | none |
| 0x04 | TUN_CONFIG | S→C | TCP | See §6.1. Version 2 only |
| 0x05 | REKEY | C→S | TCP | new_key_id u8, eph_pub 32 |
| 0x06 | REKEY_ACK | S→C | TCP | new_key_id u8, eph_pub 32 |
| 0x07 | UDP_REGISTER | C→S | TCP | none |
| 0x08 | UDP_REGISTER_ACK | S→C | TCP | none |
| 0x09 | UDP_PROBE | C→S | **UDP** | probe_nonce u64 |
| 0x0A | UDP_PROBE_PONG | S→C | **UDP** | probe_nonce u64 (echoed) |
| 0x0B | FALLBACK_NOTICE | C→S | TCP | reason u16 |
| 0x0C | ERROR | either | TCP | code u16, text_len u8, text |
| 0x0D | CLOSE | either | TCP | reason u16 |
| 0x10 | HELLO | C→S | TCP | Fields, see §4.6. Version 3 only |
| 0x11 | WELCOME | S→C | TCP | Fields, see §4.6. Version 3 only |

**FALLBACK_NOTICE reason:** 0 (NORMAL) when the user turned UDP off. Otherwise a code from §9: `TIMEOUT` when the probe got no pong or UDP went quiet for `DEAD`, `UDP_UNAVAILABLE` when the server refused UDP_REGISTER. The server only logs it.

Version 2 has 12 types, version 3 has 13. 0x03 was CLIENT_AUTH and is never used again.

**Unknown types over TCP:**
- **Version 2:** a protocol error.
- **Version 3, server:** with a non-zero request_id it answers `ERROR UNSUPPORTED` with the same request_id. With request_id 0 it ignores the message. The session continues either way.
- **Version 3, client:** ignores the message.

The message must still have a correct header. A type of the other version counts as unknown, but before HELLO or WELCOME the stricter rule of §4.6 applies.

A payload of the wrong size or a message on the wrong channel is a protocol error: over TCP, send `ERROR PROTOCOL_ERROR`, then `CLOSE`. Over UDP, drop it, and drop unknown types too.

### 6.1 TUN_CONFIG payload (version 2)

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

Payload length is `12 + (bit0 ? 17 : 0) + (bit1 ? 1 + 4 × dns_count : 0)`. Any mismatch is a protocol error.

**Client use of pushed DNS (TUN_CONFIG or WELCOME):** the client's own `tunnel.dns_servers` wins. If it's empty, the pushed list is used. If both are empty, system DNS is left unchanged.

## 7. Rekey

The client rekeys every `tunnel.rekey_interval_s`, or earlier at the counter limits in §5. One rekey at a time.

**TLS:** the client calls `SSL_key_update(SSL_KEY_UPDATE_REQUESTED)`, which renews both directions.

**UDP, only while UDP is in use:**
1. The client sends `REKEY(new_key_id = key_id + 1, eph_pub_c)`.
2. The server derives the new keys and answers `REKEY_ACK(new_key_id, eph_pub_s)`. It accepts both keys, but **keeps sending with the old key until the first valid packet arrives under the new one**. Then it switches.
3. On REKEY_ACK, the client derives the new keys, switches its send key and sends UDP_PROBE under the new key. It repeats the probe every second until it receives a packet under the new key.
4. Each side drops the old receive key `KEY_GRACE` after the first valid packet it received under the new key.
5. New keys:
   ```
   salt = SHA256(old_c2s || old_s2c)
   PRK  = HKDF-Extract(salt, X25519 shared secret)
   c2s, s2c = HKDF-Expand as in §4.5, with new_key_id
   ```
   Counters start at 0.

If the server still waits for the previous switch, it answers `ERROR REKEY_FAILED` with the same request_id, and the client tries again later. If no answer arrives within `REKEY_TIMEOUT`, the connection is lost.

## 8. Liveness and UDP rules

- **Passive liveness, per channel.** Any valid packet or frame received on a channel proves that channel is alive.
  - **TCP:** after `QUIET` (10 s) without anything, the client sends HEARTBEAT. After `DEAD` (30 s), the connection is lost.
  - **UDP (UDP mode only):** after `QUIET`, the client sends UDP_PROBE. After `DEAD`, it falls back to TCP and sends FALLBACK_NOTICE.
- **The server** answers HEARTBEAT with PONG and UDP_PROBE with UDP_PROBE_PONG. It ends a session after `SERVER_IDLE` (40 s) without anything valid, with a best-effort `CLOSE TIMEOUT`.
- **Turning UDP on:**
  1. UDP_REGISTER over TCP. The server answers UDP_REGISTER_ACK, or `ERROR UDP_UNAVAILABLE` with the same request_id.
  2. UDP_PROBE over UDP, then a pong within `UDP_PROBE_TIMEOUT`.
  3. The client moves its data to UDP. Any failure means TCP plus FALLBACK_NOTICE, and the setting is reported as rejected.
- **Turning UDP off:** the client sends FALLBACK_NOTICE(reason 0) and moves data to TCP.
- **The server sends data** on the channel it last received data on from that client.
- **Full TCP queue:** with more than `TCP_HIGH_WATER` queued, drop the IP packet **before** `SSL_write`. Never drop bytes that TLS has already produced: one missing record breaks the connection. Control messages are never dropped.

## 9. Error and close codes (u16)

| Code | Name |
|---|---|
| 0x0000 | NORMAL (CLOSE only) |
| 0x0003 | AUTH_FAILED |
| 0x0004 | NO_ADDRESS |
| 0x0005 | PROTOCOL_ERROR |
| 0x0006 | UDP_UNAVAILABLE (non-fatal reply to UDP_REGISTER) |
| 0x0007 | REKEY_FAILED (non-fatal reply to REKEY) |
| 0x0008 | SHUTDOWN |
| 0x0009 | TIMEOUT |
| 0x000A | SERVER_BUSY |
| 0x000B | INTERNAL |
| 0x000C | REVOKED: the key was removed or the session was kicked (sent as ERROR request_id 0, then CLOSE) |
| 0x000D | UNSUPPORTED: something the peer asked for isn't known here. Version 3 only. Fatal with request_id 0, otherwise it refuses that request |

0x0001 and 0x0002 belonged to the old handshake and stay unused.

## 10. Constants

The values are in `common/include/vpn/protocol.hpp`, which must match this table.

| Name | Value |
|---|---|
| DEFAULT_TCP_PORT / DEFAULT_UDP_PORT | 443 / 52550 |
| MAX_FRAME_BODY | 4096 |
| HEADER_SIZE / TAG_SIZE / UDP_PREFIX_SIZE | 10 / 16 / 4 |
| DEFAULT_MTU (server config) | 1400 |
| CONNECT_TIMEOUT / HANDSHAKE_TIMEOUT / TUN_CONFIG_TIMEOUT (also for WELCOME) | 10 s each |
| QUIET / DEAD (client, per channel) | 10 s / 30 s |
| SERVER_IDLE | 40 s |
| UDP_PROBE_TIMEOUT / UDP_SWITCH_TIMEOUT | 3 s / 5 s |
| REKEY_INTERVAL (client default) / REKEY_TIMEOUT / KEY_GRACE | 300 s / 10 s / 10 s |
| REKEY_COUNTER_THRESHOLD / COUNTER_HARD_LIMIT | 2^27 / 2^28 |
| IP_LEASE | 5 min (server config `lease_minutes`) |
| HANDSHAKES_IN_PROGRESS / HANDSHAKES_PER_IP | 16 / 5 per 10 s (server config) |
| REPLAY_WINDOW | 2048 packets |
| BACKOFF_INITIAL / BACKOFF_MAX | 1 s / 60 s, doubling. The real delay is a random 50–100% of it |
| TCP_HIGH_WATER | 256 KiB of queued TCP bytes per session |
| IO_BATCH | up to 64 packets per TUN read burst, `recvmmsg` and `sendmmsg` |
| MAX_WORKERS | 16 server network threads |
