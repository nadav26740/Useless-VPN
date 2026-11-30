# 07 Server test mode (Debug builds of `vpn-server`)

There is no separate test server (decision S12). The client is tested against the real `vpn-server`. Debug builds (`CMAKE_BUILD_TYPE=Debug`, which defines `VPN_TEST_MODE`) add the flags below. Release builds don't compile them in, and reject them as unknown options.

## 1. Test flags

| Flag | Effect | Used to test |
|---|---|---|
| `--no-udp` | UDP_REGISTER answered with `ERROR UDP_UNAVAILABLE` (same request_id, non-fatal) | Client TCP fallback and `ERR rejected` for `set tunnel.udp_enabled true` |
| `--drop-heartbeats <n>` | Ignore the next n HEARTBEATs of every session | With no other traffic, the client hits `DEAD` (30 s) and reconnects |
| `--blackhole <seconds>` | Stop sending anything to the clients for that long, including data | The client detects a dead TCP channel even while it is sending |
| `--skew <seconds>` | Add the given seconds to the ServerHello unix_time | Client clock-skew rejection |
| `--no-root` | Skip the root check, privilege drop, forwarding and NAT. Still creates vpns0 if allowed (CAP_NET_ADMIN) | Running in a network namespace under a test harness |
| `--no-tun` | Don't create vpns0. Packets for the server address are echoed back as ICMP echo replies, and everything else is dropped | Loopback integration test without privileges |

## 2. Minimal test config

The e2e scripts generate this config:

```ini
[server]
listen = 10.99.0.1
tcp_port = 4443
udp_port = 45550
public_address = 10.99.0.1
max_clients = 4
[network]
subnet = 10.8.0.0/24
mtu = 1400
ipv6_enabled = true
subnet6 = fd00:8::/64
egress_interface = veth-srv
dns_servers =
allow_client_to_client = false
[limits]
handshakes_in_progress = 16
handshakes_per_ip = 5
lease_minutes = 5
[logging]
level = debug
file =
[paths]
host_key = <tmp>/host_key
authorized_clients = <tmp>/clients/authorized_clients
users_dir = <tmp>/clients/bundles
admin_socket = <tmp>/admin.sock
state_file = <tmp>/server.state
[process]
user = nobody
```

## 3. Logging for assertions

At `debug`, the server logs every control message received and sent, and every session up and down event, as one line each in this form:

```
<time> net debug ctrl rx <TYPE> session=<id>
<time> net debug ctrl tx <TYPE> session=<id>
```

The e2e scripts grep for these lines.
