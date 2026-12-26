# Client guide

This guide connects a Linux machine to a useless-vpn server with `vpn-client`, and shows how to control it with `vpnctl`. Build and install the binaries first ([Install](install.md)).

`vpn-client` needs root: it creates `tun0` and changes routes, DNS and firewall rules. `vpnctl` talks to it through a root-only socket, so run it with `sudo` too.

## 1. Import your bundle

Your server admin gives you a file such as `alice.bundle`. It holds your private key, the server's host key and a ready client config. Install it:

```sh
sudo mkdir -p /etc/vpnclient /var/lib/vpnclient
sudo vpnctl import alice.bundle
rm alice.bundle                 # it holds your private key
```

`import` writes three files into `/etc/vpnclient` (change the folder with `--dir <path>`):

| File | Mode | Holds |
|---|---|---|
| `client_key` | 0600 | your private key |
| `known_hosts` | 0644 | the server's IP and host key. An existing line for the same IP is replaced |
| `client.conf` | | the config the server made, with `[paths]` pointing at the folder |

If `client_key` or `client.conf` already exists, `import` refuses and changes nothing. Add `--force` to replace them. It checks everything before the first write, so a refused import never leaves half a setup.

Because the server's key came in the bundle, the client trusts that server without asking.

## 2. Connect

### In the foreground

```sh
sudo vpn-client -c /etc/vpnclient/client.conf -v
```

`-c` defaults to `/etc/vpnclient/client.conf`, and `-v` turns on debug logging. Members of the group `vpnusers` can start exactly this command with `pkexec` instead of `sudo`, without a password, through the installed polkit rule ([Install](install.md#start-the-client-without-a-password-polkit-for-the-gui)):

```sh
pkexec /usr/local/bin/vpn-client -c /etc/vpnclient/client.conf -v
```

Wait for a line like `session established over tcp, protocol 3, ...`. All your IPv4 traffic now goes through the server.

Stop with Ctrl+C or `sudo vpnctl disconnect`. The client then removes everything it changed and exits with code 0.

### As a systemd service

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now vpn-client
journalctl -u vpn-client -f
```

`cmake --install` put the unit in `/usr/local/lib/systemd/system` ([Install](install.md#4-install)).

## 3. Check and control the client

```sh
sudo vpnctl status
```

```
state=RUNNING
transport=udp
tun_ip=10.8.0.2/24
tun_ip6=none
server=203.0.113.10
rx_packets=812
tx_packets=790
dropped=0
reconnects=0
rx_bytes=1045210
tx_bytes=98312
since=2026-12-18T09:30:05Z
protocol=3
server_version=0.9.6
key_exchange=x25519mlkem768
```

The counters cover every session since the client started. `rx_bytes` and `tx_bytes` count the IP packets inside the tunnel, without the VPN's own framing and encryption. `since` is when the client last reached `RUNNING`, in UTC; it is `none` in every other state.

The last three describe the current connection, and are `none` when there is none:

| Field | Means |
|---|---|
| `protocol` | the protocol version both sides agreed on. `2` with a server of version 0.5.0 or older |
| `server_version` | the server's version, as it says itself. `none` with protocol 2, which doesn't send it |
| `key_exchange` | `x25519mlkem768`: recorded traffic stays secret from a later quantum computer. `x25519`: it doesn't (see `tunnel.post_quantum` in section 4) |

| `state` | Means |
|---|---|
| `STARTUP` | reading the config and keys |
| `CONNECTING` | connecting and logging in |
| `NETWORK_SETUP` | setting up `tun0`, routes and DNS |
| `RUNNING` | connected, traffic flows |
| `RECONNECTING` | the connection was lost; it retries after 1, 2, 4 ... up to 60 seconds |
| `TERMINATING` | shutting down |

`transport` is `tcp` or `udp`. The client always logs in over TCP, then moves the data to UDP when `tunnel.udp_enabled` is true and the server's UDP port answers. If UDP stops working, it falls back to TCP without dropping the connection.

To follow what happens live:

```sh
sudo vpnctl watch          # state changes, transport switches, reconnects, until Ctrl+C
```

## 4. Settings

The config file is INI, like the server's. Change a setting while the client runs with `vpnctl set`. The client applies it and saves it to `client.conf`, keeping your comments.

```sh
sudo vpnctl get tunnel.kill_switch
sudo vpnctl set tunnel.kill_switch true
```

| Key | Default | Change while running | Meaning |
|---|---|---|---|
| `server.ip` | from the bundle | no | server IPv4 |
| `server.tcp_port` | `443` | no | |
| `server.udp_port` | `52550` | no | |
| `tunnel.udp_enabled` | `true` | yes, only while `RUNNING` | send data over UDP when possible |
| `tunnel.dns_servers` | empty | yes | up to 3 IPv4 DNS servers, comma separated. Empty uses the servers the VPN server pushes. If it pushes none, your system DNS stays |
| `tunnel.kill_switch` | `false` | yes | block all other traffic while connected or reconnecting (section 5) |
| `tunnel.udp_silent_drop` | `true` | yes | drop bad UDP packets without answering |
| `tunnel.rekey_interval_s` | `300` | yes | seconds between UDP key changes, 60–3600 |
| `tunnel.ack_spacing` | `auto` | no: edit the file and restart | send the acknowledgements of downloads in small groups over UDP instead of many at once. Some Wi-Fi links freeze for a moment otherwise, and downloads get very slow. `auto`: only when the way to the server is Wi-Fi. `on`, `off`: always or never. The TCP tunnel and uploads aren't affected |
| `tunnel.post_quantum` | `optional` | no: edit the file and restart | key exchange that a future quantum computer can't break (X25519MLKEM768). It needs OpenSSL 3.5 or later on both sides. `optional`: use it when both have it, else X25519. `required`: never connect without it. `off`: X25519 only; try this if the login hangs behind an old router, because the first message is larger with it. `vpnctl status` shows what the session uses as `key_exchange`. Version 0.5.0 doesn't know this key, so remove the line before going back to it |
| `tunnel.tun_offload` | `true` | no: edit the file and restart | let the kernel hand `tun0` TCP and UDP packets of up to 64 KB, and join the server's TCP segments and UDP datagrams before writing them. Fewer system calls per byte; the server sees no difference. The UDP part needs Linux 6.2 or later. If the kernel refuses, the client uses what it has, down to a plain `tun0`, and logs a warning |
| `tunnel.udp_offload` | `true` | no: edit the file and restart | send datagrams to the kernel in batches of up to 64 KB (UDP GSO) and take them back the same way (UDP GRO). The datagrams on the wire are the same; it only saves system calls and kernel work. Without kernel support (Linux 5.0 or later) the client sends them one by one |
| `logging.level` | `info` | yes | `error`, `warn`, `info` or `debug` |
| `logging.file` | empty | no: edit the file and restart | log file. Empty means stderr. The client opens it as root, so it can't be changed through the control socket |
| `paths.client_key` | `/etc/vpnclient/client_key` | no | |
| `paths.known_hosts` | `/etc/vpnclient/known_hosts` | no | |
| `paths.control_socket` | `/run/vpnclient/control.sock` | no | |
| `paths.control_socket_group` | empty | no | empty: only root can use the control socket (0600). A group name: the socket is 0660 and belongs to that group, so its members can run vpnctl without sudo. Add only people who may control this machine's VPN. The group must exist |
| `paths.state_file` | `/var/lib/vpnclient/state` | no | |

To change a `server.*` or `paths.*` key, edit `client.conf` and restart the client. A `set` that fails validation answers `ERR invalid <reason>` and changes nothing.

## 5. Kill switch

With `tunnel.kill_switch = true`, the client adds the nftables table `inet vpnclient_killswitch`. It drops every outgoing packet except:

- loopback,
- `tun0`,
- the server's IP on its TCP and UDP ports.

It stays on while the client reconnects, so nothing leaks when the connection drops. It is removed when the client stops (Ctrl+C, `disconnect`, or a fatal error), so it doesn't protect you after the client has exited.

## 6. DNS and IPv6

**DNS.** When there are DNS servers to use (yours in `tunnel.dns_servers`, or the ones the server pushes), the client rewrites `/etc/resolv.conf`. It saves the original first, as a backup file or, with systemd-resolved, as the symlink target, and puts it back when it stops.

**IPv6.** If the server gives you an IPv6 address, IPv6 goes through the tunnel too. If not, the client adds unreachable routes for all IPv6 (`::/1` and `8000::/1`), so IPv6 traffic fails instead of going around the VPN.

## 7. Client without a bundle

You can also set up a client yourself and let the admin add your key.

1. Make a key. This prints your public key line:

   ```sh
   sudo mkdir -p /etc/vpnclient /var/lib/vpnclient
   sudo vpnctl keygen /etc/vpnclient/client_key
   ```

   ```
   ed25519 q83vE...base64...=
   ```

2. Send that line to the server admin (it holds no secret). The admin adds it with a name ([Server guide](server.md#add-a-user-whose-key-was-made-on-the-client)) and sends you the server's fingerprint.

3. Write the config:

   ```sh
   sudo cp config/client.conf.example /etc/vpnclient/client.conf
   sudoedit /etc/vpnclient/client.conf      # set server.ip, and the ports if they aren't the defaults
   ```

4. Connect. Because the server isn't in `known_hosts` yet, the client asks you on the terminal:

   ```
   The authenticity of server '203.0.113.10' can't be established.
   ED25519 key fingerprint is SHA256:....
   Are you sure you want to continue connecting (yes/no)?
   ```

   Compare the fingerprint with the one from the admin. Answer `yes` only if they match. The key is then saved to `known_hosts` and you are not asked again.

   Without a terminal (under systemd, for example), the client waits for the answer on its control socket. `sudo vpnctl watch` shows the question as `fingerprint <ip> SHA256:...`. Answer with:

   ```sh
   sudo vpnctl fingerprint accept      # or: reject
   ```

### If the server's key changes

If `known_hosts` has a different key for the server's IP, the client refuses to connect and exits with code 1:

```
fatal: HOST KEY CHANGED for 203.0.113.10: known SHA256:..., presented SHA256:...
```

This is what an attacker in the middle looks like. Ask the admin if the server's key really changed, and compare the `presented` fingerprint with the one they give you. If it did, delete that IP's line from `known_hosts` by hand, or import a new bundle with `--force`. There is no flag to skip the check.

## 8. What the client changes on the host

| Change | Removed on stop |
|---|---|
| a route to the server's IP via your normal gateway | yes |
| `tun0` with the tunnel address | yes |
| routes `0.0.0.0/1` and `128.0.0.0/1` via `tun0`. Your default route stays as it was | yes |
| `/etc/resolv.conf`, when there are DNS servers to use | restored |
| IPv6 routes through `tun0`, or unreachable IPv6 routes | yes |
| the nftables table `inet vpnclient_killswitch`, when the kill switch is on | yes |

Each change is written to the state file (`/var/lib/vpnclient/state`) before it's made. If the client crashes or is killed with `kill -9`, start it again: it first undoes what the state file lists and logs `recovered from previous crash`. To get your network back without reconnecting, see [Troubleshooting](troubleshooting.md#the-client-crashed-and-my-network-is-broken).

## 9. `vpnctl` reference

```
vpnctl [--format=json] [-s <socket_path>] status | get [<key>] | set <key> <value> | disconnect
vpnctl [--format=json] [-s <socket_path>] fingerprint accept|reject
vpnctl [--format=json] [-s <socket_path>] watch
vpnctl [--format=json] keygen <out_path>
vpnctl [--format=json] import <bundle> [--dir /etc/vpnclient] [--force]
```

| Command | Needs a running client | Does |
|---|---|---|
| `status` | yes | state, transport, tunnel addresses, packet and byte counters, connected since, protocol version, server version, key exchange |
| `get <key>` | yes | prints one setting |
| `get` | yes | prints every setting, one `key=value` per line |
| `set <key> <value>` | yes | changes and saves one setting |
| `disconnect` | yes | the client cleans up and exits |
| `fingerprint accept` / `reject` | yes | answers the question about an unknown server |
| `watch` | yes | prints events until Ctrl+C |
| `keygen <out_path>` | no | makes a key file (0600) and prints the public key line. Refuses to overwrite a file |
| `import <bundle>` | no | installs a bundle from the server admin |
| `--version` | no | prints the version of vpnctl. `vpn-client --version` prints the client's |

`-s` defaults to `/run/vpnclient/control.sock`. Options go before the command. Exit codes: 0 on success, 1 when the client refused the command, 2 when the socket can't be reached or the usage is wrong.

### JSON output

With `--format=json` every command prints one JSON object on one line to stdout, errors included, and `watch` prints one object per event. Only the usage text goes to stderr. Values that text mode prints as `none` are `null`, counters are numbers, and setting values are strings:

```console
$ sudo vpnctl --format=json status
{"state":"RUNNING","transport":"udp","tun_ip":"10.8.0.2/24","tun_ip6":null,"server":"203.0.113.10","rx_packets":812,"tx_packets":790,"dropped":0,"reconnects":0,"rx_bytes":1045210,"tx_bytes":98312,"since":"2026-12-18T09:30:05Z","protocol":3,"server_version":"0.9.6","key_exchange":"x25519mlkem768"}
$ sudo vpnctl --format=json get
{"settings":{"server.ip":"203.0.113.10","server.tcp_port":"443",...,"paths.state_file":"/var/lib/vpnclient/state"}}
$ sudo vpnctl --format=json set tunnel.rekey_interval_s 5
{"error":"invalid","text":"..."}
$ sudo vpnctl --format=json watch
{"event":"state","state":"RECONNECTING"}
{"event":"reconnect","delay_ms":1730,"reason":"connection lost"}
```

| Exit | `error` |
|---|---|
| 1 | the client's error code (`invalid`, `rejected`, `busy`, `not_connected`, `unknown_key`, `no_pending_fingerprint`, ...), or `import_failed` / `keygen_failed` |
| 2 | `no_access` (run it with sudo, or see `paths.control_socket_group`), `not_running` (no client on the socket), `usage`, or `io` |

Fields may be added in later versions, so ignore the ones you don't know. Every command, field and event is listed in [`SRD/docs/04-config-and-control.md`](../SRD/docs/04-config-and-control.md) §5.

The control socket speaks a simple line protocol, which a GUI can use too. It is described in [`SRD/docs/04-config-and-control.md`](../SRD/docs/04-config-and-control.md) §4.
