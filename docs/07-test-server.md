# 07 Minimal test server (`vpn-test-server`)

This server exists only to test the client end to end. It implements the server side of `02-protocol.md` for **one client at a time**. It isn't the real server: there's no IP pool, no multi-client routing and no NAT. It reuses `vpn_common` for all codecs and crypto.

## 1. Command line

```
vpn-test-server --host-key <path> --authorized <path>
                [--listen 0.0.0.0] [--tcp-port 443] [--udp-port 52550]
                [--tun-ip 10.8.0.1/24] [--client-ip 10.8.0.2]
                [--no-udp] [--reject-setting <key>]... [--drop-heartbeats <n>]
                [--tun-ip6 fd00:8::1/64] [--client-ip6 fd00:8::2]
                [--skew <seconds>] [-v]
```

| Flag | Purpose in tests |
|---|---|
| `--no-udp` | Answer UDP_REGISTER with `ERROR SETTING_REJECTED` (same request_id, non-fatal) and NACK `tunnel.udp_enabled=true`, to test the TCP fallback |
| `--reject-setting <key>` | Always NACK this key with `SETTING_REJECTED` |
| `--drop-heartbeats <n>` | Ignore the next n HEARTBEATs, to test the missed-heartbeat reconnect |
| `--skew <s>` | Add s seconds to the ServerHello unix_time, to test the clock-skew rejection |
| `--tun-ip6` + `--client-ip6` | Give `vpnsrv0` an IPv6 address and assign `--client-ip6` in TUN_CONFIG (features bit0 = 1). Without them, no IPv6 is assigned |

## 2. Behaviour

- **One libuv loop** with: a TCP listener (`uv_tcp_t`), a UDP socket (`uv_udp_t`), its own TUN device `vpnsrv0` (configured with `--tun-ip`, up, via libmnl) and timers.
- **A second client while one is active** gets `HandshakeReject(SERVER_BUSY)` and is closed.
- **Handshake** (`02-protocol.md` §4):
  - Version, skew and nonce-cache checks.
  - ServerHello signed with the host key.
  - Keys derived as specified.
- **Auth:**
  - Verify CLIENT_AUTH against `--authorized`, then send `TUN_CONFIG(tun_ip = --client-ip, prefix_len = prefix of --tun-ip, session_id = random u32, features, [tun_ip6 = --client-ip6, prefix6_len = prefix of --tun-ip6])`.
  - On failure: `ERROR AUTH_FAILED` + `CLOSE`.
- **Control messages:**

  | Message | Response |
  |---|---|
  | HEARTBEAT | PONG (unless dropping) |
  | REKEY | REKEY_ACK, with the switch rules in §7 |
  | SETTINGS_CHANGE | ACK or NACK per `02-protocol.md` §8 and the flags |
  | UDP_REGISTER | UDP_REGISTER_ACK; remember that UDP is allowed for this session |
  | UDP_PROBE (on UDP) | UDP_PROBE_PONG to the sender's address |
  | FALLBACK_NOTICE | Log it; send data on TCP from now on |
  | CLOSE | Close the session and wait for the next client |

- **Data:**
  - A data frame from the client is decrypted and its IP packet written to `vpnsrv0`.
  - A packet read from `vpnsrv0` is encrypted and sent to the client on the transport the client last sent data on.
  - Result: from the client's namespace, `ping 10.8.0.1` (and `ping -6 fd00:8::1` with IPv6 enabled) works through the tunnel.
- **UDP address:**
  - The server remembers the client's UDP address from the last valid datagram for that session_id.
  - A datagram with an unknown session_id, or one that fails AEAD, is dropped silently.
- **Logging:** every received and sent control message is logged at `info`, which the e2e test asserts on.

## 3. Files

The host key and authorized list use the formats in `04-config-and-control.md` §3. Generate them with `vpnctl keygen`.

## 4. Out of scope

Multiple clients, an IP pool, forwarding or NAT to the internet, its own kill switch, a config file, and daemon mode.
