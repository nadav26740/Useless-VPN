# 11 Server OS integration (Linux, main thread)

These are the server-side implementations of the shared `vpn_os` helpers (TUN, netlink, nftables, see `06` §1) plus `SysctlForwarding`, `NftNatTable` and the privilege drop. As on the client, every change is recorded in the state file **before** it's made, and every undo step is idempotent.

## 1. Setup order (`ServerNetworkSetup.setup`, as root)

1. Find the egress interface: `egress_interface`, or the output interface of the IPv4 default route (`RTM_GETROUTE`). If neither exists, setup fails.
2. Create TUN `vpns0` (`IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE`, the first queue also `IFF_TUN_EXCL`, one queue per worker, `O_NONBLOCK | O_CLOEXEC`). With `tun_offload = true` every queue also has `IFF_VNET_HDR`, and `TUNSETOFFLOAD` turns on `TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN | TUN_F_USO4 | TUN_F_USO6` (the flags are per device). If the kernel refuses the UDP flags (before Linux 6.2), the server asks again for the others and logs a warning. If that fails too, the queues are closed and opened again without offloads, and the server logs a warning (decision S18). Add `<subnet .1>/<prefix>`, plus `<subnet6>::1/64` if `ipv6_enabled`. Set the MTU and bring the link up. The kernel adds the connected routes for the VPN subnets.
3. Forwarding: record the old values, then write `1` to `/proc/sys/net/ipv4/ip_forward`, and to `/proc/sys/net/ipv6/conf/all/forwarding` if `ipv6_enabled`. A setting that already has the wanted value is not written, here and when it is restored: in a container `/proc/sys` may be read-only (Docker's default, and AppArmor's `docker-default` profile), and `docker run --sysctl` turns forwarding on instead (owner, 2026-12-22).
4. Install the NAT table (§2).

`teardown()` runs 4 → 1: remove the table, restore the old forwarding values, close the vpns0 queues (the kernel deletes the device with its last queue). Then it truncates the state file to zero length. An empty state file means a clean shutdown.

A vpns0 this run doesn't hold is never deleted: after a crash it is gone already, and otherwise it belongs to another server that is running (its `IFF_TUN_EXCL` queue is why this run failed).

## 2. NAT and forward table (`NftNatTable`, libnftables, one transaction)

```
table inet useless_vpn_nat {
  chain postrouting {
    type nat hook postrouting priority srcnat; policy accept;
    ip  saddr <subnet>  oifname "<egress>" masquerade
    ip6 saddr <subnet6> oifname "<egress>" masquerade      # only if ipv6_enabled
  }
  chain forward {
    type filter hook forward priority filter; policy accept;
    iifname "vpns0" oifname "<egress>" accept
    iifname "<egress>" oifname "vpns0" ct state established,related accept
    iifname "<egress>" oifname "vpns0" drop
  }
}
```

`remove()` deletes the whole table.

**Limitation:** if another table on the host (ufw, Docker, firewalld) has a forward chain with `policy drop`, that verdict still wins. The admin has to allow `vpns0` ↔ egress in that firewall. The server logs `warn` when it finds another `forward`-hook chain with policy drop.

Client-to-client traffic never reaches the kernel. The server forwards it internally, or drops it (`09` §5).

## 3. Sysctls after the privilege drop

Restoring the forwarding values happens after the drop. Linux gives `CAP_NET_ADMIN` holders root-equivalent access to the network namespace's `net.*` sysctls, so `SysctlForwarding.restore()` works without root. If the write fails anyway (for example EACCES on a hardened kernel), the server logs `error`, keeps that entry in the state file and continues. `vpn-server --cleanup`, run as root, finishes the job.

## 4. Privilege drop (`os::drop_privileges`, before any other thread exists)

This must run in the main thread **before** the workers start, and before anything that starts libuv's thread pool (no `uv_fs_*`, `uv_queue_work` or `uv_getaddrinfo` before it). Capabilities are per thread, and threads created afterwards inherit the dropped set.

1. Look up `process.user` (`getpwnam_r`). If it doesn't exist, exit 1.
2. `prctl(PR_SET_KEEPCAPS, 1)`.
3. `setgroups(1, &gid)`, then `setgid(gid)`, then `setuid(uid)`. Verify with `getresuid`/`getresgid` that no ID is still 0.
4. `capset()` with permitted = effective = `{CAP_NET_ADMIN, CAP_NET_BIND_SERVICE}` and inheritable = 0. Use the raw syscall with `<linux/capability.h>`, so no libcap dependency.
5. `prctl(PR_SET_KEEPCAPS, 0)` and `prctl(PR_SET_NO_NEW_PRIVS, 1)`.
6. Check that `/proc/self/status` `CapEff` equals exactly those two bits. If not, exit 1.

Files that main still writes after the drop live in `/etc/vpnserver/clients/`, which `vpnserver` owns (`10` §2). The host key, the state file and the admin socket are opened or bound before the drop.

## 5. State file and crash recovery

`paths.state_file` is INI and recorded as each step is done:

```ini
[network]
tun_created = vpns0
ipv4_forward_old = 0
ipv6_forward_old = 0          ; present only if IPv6 forwarding was changed
nat_table = useless_vpn_nat
```

**At startup (root):**
- **Non-empty file:** undo the entries in reverse order (delete the table, restore the forwarding values; vpns0 went with the crashed process), log `warn "recovered from previous crash"`, and empty the file.
- **Empty or missing file:** nothing to do.

`vpn-server --cleanup` runs the same recovery and exits.

## 6. systemd

`config/vpn-server.service`:
- `Type=simple`, `ExecStart=/usr/local/bin/vpn-server -c /etc/vpnserver/server.conf`
- `ExecStopPost=+/usr/local/bin/vpn-server --cleanup -c /etc/vpnserver/server.conf` (the `+` runs it with full privileges)
- `Restart=on-failure`
- `RuntimeDirectory=vpnserver`, `RuntimeDirectoryMode=0750`, `StateDirectory=vpnserver`

The service starts as root, and the server drops privileges itself (decision S11).

`cmake --install` installs both units (`06` §3). The `vpnserver` user and `/etc/vpnserver` stay manual setup steps.
