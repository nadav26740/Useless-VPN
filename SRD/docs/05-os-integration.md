# 05 OS integration (Linux, main thread)

The tunnel settings come from TUN_CONFIG in protocol version 2 and from WELCOME in version 3 (`02` §4.6). "TUN_CONFIG" below means either.

All of this lives behind interfaces (`SRD/client/uml/4-os.mermaid`): `ITunDevice`, `IRouteManager`, `IDnsManager` and `IKillSwitch`, with `NetworkSetup` as the facade. Every step records itself in the state file **before** it changes anything, so teardown and crash recovery know exactly what to undo. Every undo step is idempotent: undoing something that isn't there counts as success.

## 1. Setup order (`NetworkSetup.setup`)

1. Snapshot the IPv4 default route (gateway and ifindex) via `RTM_GETROUTE`. With no default route, setup fails.
2. Add a host route: `server_ip/32` via the original gateway on the original interface.
3. Create tun0 (§2) with the assigned IPv4 address, prefix and the MTU from TUN_CONFIG, plus the IPv6 address when TUN_CONFIG has one, and bring it up.
4. Add the "def1" routes `0.0.0.0/1` and `128.0.0.0/1` via tun0. The original default route stays untouched, so restoring means deleting two routes.
5. Set DNS (§4) from the effective list: `tunnel.dns_servers` if set, otherwise the list pushed in TUN_CONFIG. If both are empty, DNS is left alone.
6. IPv6 (§5).
7. Kill switch if `tunnel.kill_switch = true` (§3).

`teardown(keep_for_kill_switch)` reverses steps 7→1. With `keep = true` (a reconnect with the kill switch on), it keeps everything. The next `setup()` then finds tun0 up and only updates it: it replaces the IPv4 address, and the IPv6 address if there is one, on tun0 (`RTM_DELADDR` + `RTM_NEWADDR`), then adds the routes through tun0 again: the kernel drops a device's IPv4 routes with its last IPv4 address. If IPv6 availability changed between sessions, it also switches between the routed and blocked IPv6 setup.

## 2. tun0 (`LinuxTun`)

- `open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC)`, then `ioctl(TUNSETIFF)` with name `tun0` and `IFF_TUN | IFF_NO_PI`.
- Address via netlink `RTM_NEWADDR` (`IFA_LOCAL` + `IFA_ADDRESS`, prefix from TUN_CONFIG). MTU and up via `RTM_NEWLINK` (`IFLA_MTU`, `IFF_UP`).
- Packets are raw IPv4 or IPv6 without a packet-information header. Reads and writes are one packet each. EAGAIN means stop for now: on a read, wait for the next readable event, and on a write, drop the packet.
- With `tunnel.tun_offload = true` (default, decision C14), tun0 is opened with `IFF_VNET_HDR` too, and `TUNSETOFFLOAD` turns on `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN | TUN_F_USO4 | TUN_F_USO6`. Then every read and write starts with a 10-byte virtio-net header, and one read or write can carry a TCP or UDP packet of up to 64 KB (`03` §3). If the kernel refuses the UDP flags (before Linux 6.2), only the TCP ones are used, with a warning. If it refuses those too, tun0 is closed and opened again without offloads, and main logs a warning. A tun0 the kill switch keeps across a reconnect keeps its offloads.
- The fd belongs to the main thread. The network thread only polls, reads and writes it between START_DATA and STOPPED.

## 3. Kill switch (`NftKillSwitch`, libnftables)

It uses its own table, so it never touches the user's rules:

```
table inet vpnclient_killswitch {
  chain output {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    oifname "tun0" accept
    ip daddr <server_ip> tcp dport <tcp_port> accept
    ip daddr <server_ip> udp dport <udp_port> accept
  }
}
```

`disable()` deletes the whole table. Write the rules as text and apply them with one `nft_run_cmd_from_buffer` call, so they take effect together.

## 4. DNS (`ResolvConfDns`)

1. If `/etc/resolv.conf` is a symlink (systemd-resolved stub), record the link target in the state file. Otherwise copy the file to `/var/lib/vpnclient/resolv.conf.bak`.
2. Write a new `/etc/resolv.conf` atomically (temp file plus `rename`) with one `nameserver <ip>` line per server.
3. **Restore:** recreate the symlink, or rename the backup back into place.

## 5. IPv6

- **IPv6 assigned:** add `tun_ip6/prefix6_len` to tun0 (`RTM_NEWADDR`, `AF_INET6`), then the routes `::/1` and `8000::/1` via tun0. The server endpoint is IPv4, so no IPv6 host route is needed.
- **No IPv6 assigned:** add unreachable routes `::/1` and `8000::/1` (`RTN_UNREACHABLE`) via netlink, so IPv6 traffic fails fast instead of leaking. Remove them on teardown. If the host has no IPv6, skip this and record that it was skipped.

## 6. State file and crash recovery

`paths.state_file` is INI. It's written atomically (temp file, `fsync`, rename) after every recorded step:

```ini
[network]
orig_gateway = 192.168.1.1
orig_ifindex = 2
server_route = 203.0.113.10/32
tun_created = tun0
def1_routes = true
ipv6_mode = routed                ; routed | blocked | skipped
[dns]
mode = file                       ; file | symlink | none
backup = /var/lib/vpnclient/resolv.conf.bak
symlink_target =
[killswitch]
enabled = true
```

At startup, if the file exists: undo the recorded entries in reverse order, log `warn "recovered from previous crash"`, and delete the file. After a clean teardown, the file is deleted.

- tun0 is undone by closing its descriptor. A tun0 this run doesn't hold is never deleted: after a crash it is gone already, and otherwise it belongs to another program.
- Entries that only hold facts (`orig_gateway`, `orig_ifindex`, `backup`, `symlink_target`) stay recorded while the step that needs them (`server_route`, `dns.mode`) does, so a failed undo can be tried again.

## 7. Privileges

At startup: if `geteuid() == 0`, the client continues. Otherwise it checks with `capget()` that `CAP_NET_ADMIN` is in the effective set, **and** that `/etc/resolv.conf` is writable when `tunnel.dns_servers` isn't empty. If not, it logs `error "requires root or CAP_NET_ADMIN"` and exits 1.

The GUI starts the client as root with `pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf [-v]`. The polkit rule `config/50-useless-vpn.rules` lets members of the group `vpnusers` do that without a password (decision C17); every other command line falls through to polkit's normal rules. The client itself doesn't know how it was started.

## 8. systemd unit

`config/vpn-client.service`, installed by `cmake --install` (`06` §3): `Type=simple`, `ExecStart=/usr/local/bin/vpn-client -c /etc/vpnclient/client.conf`, `Restart=on-failure`, `RuntimeDirectory=vpnclient`, `StateDirectory=vpnclient`.
