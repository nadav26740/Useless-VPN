# Troubleshooting

Start every investigation with debug logging. Run the program in the foreground with `-v`, or set `logging.level = debug`. With systemd, read the log with `journalctl -u vpn-server` or `journalctl -u vpn-client`. The logs never contain keys or packet contents, so you can share them. Never share `client_key`, `host_key` or a bundle.

## Building

**`Package 'libnftables' not found`** (or another library). Install the `-dev` / `-devel` package, not only the runtime library. See [Install](install.md#1-prerequisites).

## `vpnctl` or `vpnserverctl` exits with code 2

It couldn't reach the socket, or the command line is wrong.

- Is the program running? `systemctl status vpn-client` or `vpn-server`.
- Did you use `sudo`? The sockets are root-only by default (the server's belongs to `process.user`). `paths.control_socket_group` in `client.conf` opens the client's to a group.
- Does the program use another socket path? Pass it with `-s`, as in `paths.control_socket` or `paths.admin_socket`.

Exit code 1 means the program answered and refused the command. The message after `ERR` says why.

## The server doesn't start

It exits with code 1 and logs the reason. Common causes:

| Log says something about | Fix |
|---|---|
| an unknown, duplicate or missing key | compare `server.conf` with `config/server.conf.example`. Every key must be known, and required keys must be there |
| `public_address` | it's required: set the IPv4 that clients connect to |
| `process.user` | the user must exist: `useradd --system vpnserver` |
| `subnet`, `subnet6`, `mtu`, `max_clients`, `workers` | out of range: a /24, a /64, 576–1500, 1–253, 1–16 |
| `authorized_clients` | a bad line. Names are `[a-z0-9_-]{1,32}` and unique, keys are unique, an `ip=` is inside `subnet`, not `.1`, and unique |
| the host key | the file is missing, not 0600, or not owned by root |
| binding a port | another program uses the port (a web server on 443?). Pick another `tcp_port` |
| `vpns0` | another `vpn-server` is already running |
| `post_quantum = required needs OpenSSL 3.5 or later` | this machine's OpenSSL has no ML-KEM: use `optional`, or a system with OpenSSL 3.5 |
| `can't write /proc/sys/net/ipv4/ip_forward` | in a container: add `--sysctl net.ipv4.ip_forward=1` to `docker run` ([Docker](docker.md#3-run-it)) |

## The client doesn't connect

`vpnctl status` stays at `CONNECTING` or `RECONNECTING`, and the log shows `reconnecting in ... ms`.

1. Check that the server is reachable on the TCP port, from the client:

   ```sh
   nc -vz <server ip> 443
   ```

   If not, look at the server's firewall and at `server.ip` and `server.tcp_port` in `client.conf`.
2. Check the server's log for the client's IP. If it shows nothing, the packets don't arrive.
3. Too many logins from one IP in 10 seconds are refused (`limits.handshakes_per_ip`). Wait a moment.
4. `the TLS handshake failed` with `post_quantum = required` on one side: the other side has no OpenSSL 3.5, or has `post_quantum = off`. Use `optional`, or upgrade it.
5. The login hangs until it times out, although the TCP port answers. The first message is larger with post-quantum key exchange, and some old routers can't handle that. Set `tunnel.post_quantum = off` in `client.conf` and restart the client.

The client exits with code 1 instead of retrying when:

- **Login refused.** The user's key isn't in `authorized_clients` (deleted, or never added), or `client_key` doesn't match it. Ask the admin to check `vpnserverctl list_users`.
- **`HOST KEY CHANGED`.** See [If the server's key changes](client.md#if-the-servers-key-changes).
- **`client_key` permissions.** It must be mode 0600 and owned by root.
- **`post_quantum = required` without OpenSSL 3.5** on the client itself.
- **No default route.** The client needs one to route to the server. Connect to a network first.

## Connected, but no internet

The client is `RUNNING` and `ping 10.8.0.1` works, but nothing beyond the server does.

- **Forwarding is blocked on the server.** Look for `forward chain <name> has policy drop` in the server's log, and allow forwarding from `vpns0` ([Server guide](server.md#open-the-firewall)).
- **The wrong egress interface.** With several uplinks, set `network.egress_interface` to the one that reaches the internet.
- **Only names fail.** `ping 1.1.1.1` works but `ping example.com` doesn't: a DNS problem. Check `cat /etc/resolv.conf` on the client, and the server's `network.dns_servers` or the client's `tunnel.dns_servers`.
- **Some sites hang.** This can be an MTU problem. Lower `network.mtu` on the server (for example to 1280) and restart it.

## The transport stays `tcp`

The client tries UDP when `tunnel.udp_enabled` is true, and stays on TCP if UDP doesn't work. The log says why (`UDP was refused`, or `no UDP socket`).

- Open `udp_port` in the server's firewall.
- If the server has several IPv4 addresses and `listen = 0.0.0.0`, UDP replies may leave from the wrong address. Set `listen` to the address clients use.
- Some networks block UDP. TCP is the fallback for that.

## The UDP tunnel is slow

On a fast local link UDP and TCP are about equally fast. On some Wi-Fi links downloads over UDP were several times slower than over TCP: the link froze for about 0.1 s whenever the client sent a dozen or more small packets at once, as it does during a download.

- Use a client newer than 0.9.6. On Wi-Fi it sends these packets in small groups (`tunnel.ack_spacing = auto`), and its log says `TCP acknowledgements over UDP are spaced out`.
- The same problem without Wi-Fi on this machine, for example behind a Wi-Fi repeater: try `ack_spacing = on` under `[tunnel]` in `client.conf`, and restart the client.
- Compare both: `sudo vpnctl set tunnel.udp_enabled false`, run the same download again, then set it back to `true`. If TCP is much faster for you, leave UDP off.
- Version 0.5.0 has small UDP socket buffers, drops bursts, and can be far slower still.
- Look in the server's log for `the UDP sockets have buffers under ... bytes`. The kernel then gave it less than it asked for, and bursts may be dropped. Raise `net.core.rmem_max` and `net.core.wmem_max` on that host.

## An older version doesn't start after going back to it

A version refuses a config key it doesn't know. Before you go back to 0.9.6 or older, remove the `udp_rate_mbit` line from `server.conf` and the `ack_spacing` line from `client.conf`. Before you go back to 0.5.0, also remove the `post_quantum` line from `client.conf` and `server.conf`.

## The client crashed and my network is broken

If `vpn-client` was killed (`kill -9`, a crash), it couldn't remove its routes, DNS change or kill switch. The easy fix is to start it again: it first undoes what `/var/lib/vpnclient/state` lists, logs `recovered from previous crash`, then connects. Stop it normally afterwards if you don't want the VPN.

To fix it by hand without the client:

```sh
sudo nft delete table inet vpnclient_killswitch        # the kill switch, if it was on
sudo ip route del 0.0.0.0/1
sudo ip route del 128.0.0.0/1
sudo ip -6 route del ::/1                              # IPv6 routes (tunnel or unreachable)
sudo ip -6 route del 8000::/1
cat /var/lib/vpnclient/state                           # shows server_route and the DNS mode
sudo ip route del <server_route from the state file>
```

For DNS, look at `[dns]` in the state file. `mode = file` means the old file is at the `backup` path: move it back to `/etc/resolv.conf`. `mode = symlink` means `/etc/resolv.conf` was a link to `symlink_target`: recreate it with `sudo ln -sf <symlink_target> /etc/resolv.conf`.

Then remove the state file, so the next start doesn't undo it again:

```sh
sudo rm /var/lib/vpnclient/state
```

`tun0` disappears by itself when the process dies.

## The server crashed

```sh
sudo vpn-server --cleanup -c /etc/vpnserver/server.conf
```

It restores the forwarding sysctls and removes the NAT table, using `/var/lib/vpnserver/state`. The systemd unit runs it after every stop. A normal start also does it first.

## Reporting a bug

Include the version (`vpn-client --version`, `vpn-server --version`) or commit, your distribution, the command you ran and the `-v` log of both sides. Report security problems privately, as [`SECURITY.md`](../SECURITY.md) explains.
