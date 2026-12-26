# 04 Config, keys and control socket

## 1. Config file

Default path: `/etc/vpnclient/client.conf`. Override it with `vpn-client -c <path>`. An example is in `config/client.conf.example`.

```ini
; vpn-client configuration
[server]
ip = 203.0.113.10
tcp_port = 443
udp_port = 52550

[tunnel]
udp_enabled = true
dns_servers =                   ; comma separated IPv4 list; empty = use DNS pushed by the server, or keep system DNS
kill_switch = false
udp_silent_drop = true
rekey_interval_s = 300            ; client-only, the server never needs it
tun_offload = true                ; TCP and UDP offloads on tun0, if the kernel has them
udp_offload = true                ; UDP GSO and GRO on the UDP socket, if the kernel has them
ack_spacing = auto                ; auto | on | off: send TCP acknowledgements in small groups over UDP; auto = only on Wi-Fi (C18)
post_quantum = optional           ; optional | required | off: post-quantum key exchange. Restart to change

[logging]
level = info                    ; error | warn | info | debug
file =                          ; empty = stderr. Restart to change

[paths]
client_key = /etc/vpnclient/client_key
known_hosts = /etc/vpnclient/known_hosts
control_socket = /run/vpnclient/control.sock
control_socket_group =             ; empty: root only (0600). A group: 0660 for its members
state_file = /var/lib/vpnclient/state
```

**Parsing rules**
- Sections look like `[name]`. Entries are `key = value`, with whitespace around keys and values trimmed.
- Comments start with `;` or `#`, either on their own line or after a value preceded by whitespace.
- Booleans: `true`/`false`, `on`/`off`, `1`/`0`. Saving always writes `true`/`false`.
- An unknown section or key, a duplicate key, or a missing required key makes the config invalid, and the client exits 1 at startup.
- **Saving preserves the file:** the parser keeps every line (comments, blank lines and order). Saving replaces only the value part of changed `key = value` lines and keeps a trailing comment on that line. A key missing from the file is appended at the end of its section, and a missing section is appended at the end of the file. Then: write `<path>.tmp`, `fsync`, `rename()` over the original.

## 2. Settings registry

Each setting has one descriptor: key, type, validator, `runtime_mutable` and `needs_server`. Adding a setting means adding one descriptor. The MTU and the liveness timings aren't settings: the server pushes the MTU in TUN_CONFIG, and QUIET/DEAD are fixed (`02` §8, §10).

| Key | Type / range | Default | Runtime mutable | Needs server |
|---|---|---|---|---|
| server.ip | IPv4 dotted quad | required | no | |
| server.tcp_port | 1–65535 | 443 | no | |
| server.udp_port | 1–65535 | 52550 | no | |
| tunnel.udp_enabled | bool | true | yes | **yes**: turning it on needs UDP_REGISTER_ACK plus a successful probe (`02` §8) |
| tunnel.dns_servers | IPv4 list, ≤ 3 | empty (use server-pushed DNS) | yes | no (main re-applies DNS) |
| tunnel.kill_switch | bool | false | yes | no (main enables or disables the nftables table) |
| tunnel.udp_silent_drop | bool | true | yes | no (forwarded to the network thread) |
| tunnel.rekey_interval_s | 60–3600 | 300 | yes | no (client-only, forwarded to the network thread) |
| tunnel.tun_offload | bool | true | no: tun0 is reopened, so edit the file and restart | |
| tunnel.udp_offload | bool | true | no: the UDP socket stays open for the session, so edit the file and restart | |
| tunnel.ack_spacing | `auto`, `on`, `off` | auto | no: it is decided when the UDP socket opens, so edit the file and restart | no |
| tunnel.post_quantum | `optional`, `required`, `off` | optional | no: edit the file and restart | no: each side has its own setting, and TLS finds what both allow (`02` §4.1) |
| logging.level | enum | info | yes | no |
| logging.file | path or empty | empty | no: the client opens it as root, so whoever may use the control socket (`paths.control_socket_group`) could otherwise pick a file for root to write. Edit the file and restart (owner, 2026-12-18) | |
| paths.* | path | as above | no | |

**Local validation fails** when the key is unknown, the setting isn't runtime-mutable (any `server.*` or `paths.*` key, `tunnel.tun_offload`, `tunnel.udp_offload`, `tunnel.ack_spacing`, `tunnel.post_quantum` and `logging.file`), or the value is out of range. Any of these gets `ERR invalid <reason>` (decision C11). Nothing changes and the client keeps running.

## 3. Key and trust files

All of these are text files, one entry per line. Lines starting with `#` are ignored.

| File | Format | Permissions |
|---|---|---|
| `client_key` | One line: base64 (standard, padded) of the 32-byte Ed25519 **seed**. The public key comes from `crypto::ed25519_public` | Must be `0600` and owned by root. Refuse to start otherwise |
| `known_hosts` | `<server_ip> ed25519 <base64 32-byte pub>` | 0644 |
| Server `authorized_clients` | `ed25519 <base64 32-byte pub> name=<name> [ip=<IPv4>]` (see `10-server-config-and-admin.md`) | 0600, owner vpnserver |
| Server host key | Same format as `client_key` | 0600 |

**Fingerprint** shown to users: `SHA256:` + base64 (no padding) of `SHA256(server_pub)`, the same style as OpenSSH.

**Host-key check** (on the network thread during the TLS handshake, `03` §1; main asks the user and saves the key):

| Situation | Action |
|---|---|
| IP not in known_hosts | Prompt. On accept, append the line atomically, by writing a temp file and renaming it |
| IP present, key equal | Continue |
| IP present, key different | Log `HOST KEY CHANGED for <ip>` with both fingerprints and terminate. There's no override flag: the user has to edit known_hosts by hand |

**Key generation:** `vpnctl keygen <out_path>` writes a new seed file (0600) and prints `ed25519 <base64 pub>`, the key part of a server authorized_clients line. The server uses the same command for its host key. Normally, though, users are created on the server with `vpnserverctl create_user` (`10` §4).

## 4. Control socket protocol (vpnctl and GUI)

The socket is a Unix stream socket at `paths.control_socket`. The client creates its directory if needed, removes a stale socket file first, and sets mode `0600`, so only root can use it. When `paths.control_socket_group` names a group, the mode is `0660` and the file belongs to that group, so its members can run vpnctl without sudo (for the GUI). A group that doesn't exist stops the startup with an error. Several clients can be connected at once.

- **Framing:** UTF-8 text lines ending in `\n`, at most 1024 bytes. A longer line gets `ERR line_too_long` and the connection is closed.
- **Fields** are separated by single spaces. Values can't contain spaces, except the free text at the end of `ERR` and `EVENT` lines.
- **Order:** every command gets exactly one reply line (`OK ...` or `ERR <code> [text]`), in order. `EVENT` lines are asynchronous and go only to clients that sent `subscribe`.

### Commands

| Command | Reply | Notes |
|---|---|---|
| `status` | `OK state=<STATE> transport=<tcp\|udp\|none> tun_ip=<ip/prefix\|none> tun_ip6=<ip6/prefix\|none> server=<ip> rx_packets=<n> tx_packets=<n> dropped=<n> reconnects=<n> rx_bytes=<n> tx_bytes=<n> since=<time\|none> protocol=<2\|3\|none> server_version=<text\|none> key_exchange=<x25519mlkem768\|x25519\|none>` | `<STATE>` is one of the `ClientState` names. The counters cover every session since the client started. `rx_bytes` and `tx_bytes` are the IP bytes of `rx_packets` (written to tun0) and `tx_packets` (sent to the server), before framing and encryption. `since` is when the client last entered RUNNING, in ISO 8601 UTC to the second (`2026-12-18T09:30:05Z`), or `none` when it isn't RUNNING. `protocol`, `server_version` and `key_exchange` describe the current session and are `none` when the client isn't RUNNING. `server_version` is also `none` with a version 2 server, which doesn't send it. New fields are added at the end, so readers must ignore keys they don't know |
| `get <key>` | `OK <key>=<value>` / `ERR unknown_key` | `<key>` as `section.key` |
| `set <key> <value>` | `OK` / `ERR rejected <reason>` / `ERR busy` / `ERR not_connected` / `ERR invalid <reason>` | `set tunnel.udp_enabled true` replies only after the UDP switch finishes (at most `UDP_SWITCH_TIMEOUT` + `UDP_PROBE_TIMEOUT`). Every other key replies immediately |
| `fingerprint accept` / `fingerprint reject` | `OK` / `ERR no_pending_fingerprint` | |
| `subscribe` | `OK` | Then receives `EVENT` lines |
| `disconnect` | `OK` | Then the client terminates (exit 0) |
| `quit` | (connection closed) | Closes only this control connection |
| anything else | `ERR bad_command` | |

`ERR not_connected` is returned for `tunnel.udp_enabled` changes while the state isn't RUNNING.

### Events

| Event | When |
|---|---|
| `EVENT state <STATE>` | Every state change |
| `EVENT fingerprint <server_ip> SHA256:<b64>` | An unknown server needs confirmation (no TTY) |
| `EVENT transport <tcp\|udp> <reason>` | Transport switch or fallback |
| `EVENT setting <key> applied` / `EVENT setting <key> rejected <reason>` | Settings result |
| `EVENT reconnect <delay_ms> <reason>` | A reconnect is scheduled |

## 5. vpnctl

```
vpnctl [--format=json] [-s <socket_path>] status | get [<key>] | set <key> <value> | disconnect
vpnctl [--format=json] [-s <socket_path>] fingerprint accept|reject
vpnctl [--format=json] [-s <socket_path>] watch     # sends subscribe, prints events until Ctrl+C
vpnctl [--format=json] keygen <out_path>            # offline, needs no running client
vpnctl [--format=json] import <bundle> [--dir /etc/vpnclient] [--force]   # offline, installs a server-made user bundle
```

The options go before the command, in any order, each at most once. `--format=text` is the default and may be given too.

`vpnctl get` without a key prints every setting `get` can read, one `key=value` per line in the order of §2. A socket line holds at most 1024 bytes, so vpnctl sends one `get` per key over one connection; there is no socket command for it. A key the client answers with `ERR unknown_key` (a client older than vpnctl) is left out.

`vpnctl import` reads the bundle format in `10-server-config-and-admin.md` §5 and writes three things into `--dir` (default `/etc/vpnclient`):
- `client_key` (0600). An existing one is replaced only with `--force`, and is written last, so a failed import never loses the old key.
- The known_hosts line, replacing an existing line for the same IP.
- `client.conf`, with `paths.client_key` and `paths.known_hosts` set to the files in `--dir`, made absolute. Every other line stays as the server wrote it. An existing one is overwritten only with `--force`.

Everything that can refuse the import (an unreadable bundle, a malformed known_hosts, a `client.conf` or `client_key` already there without `--force`) is checked before the first write, so a refused import changes nothing.

Because the server key arrives in the bundle, the first connect needs no fingerprint prompt.

`vpnctl --version` prints `vpnctl <version>`: its own version, without asking the client. The server's is `server_version` in `status`.

Exit codes: 0 when the reply starts with `OK`, 1 on `ERR` (or a refused `import` or `keygen`), 2 when it can't connect to the socket or the usage is wrong. vpnctl uses plain blocking sockets, not libuv.

### JSON output (`--format=json`)

Approved by the owner on 2026-12-18 for the GUI (decision C16). Without the option vpnctl prints what it printed before.

- Every command prints exactly one JSON object on one line to stdout, errors included. `watch` prints one object per event (JSON Lines). Nothing goes to stderr except the usage text.
- Exit codes stay 0, 1 and 2, as above.
- Objects are flat; the only nesting is `settings` in `get` without a key. A value that is `none` in text is `null`. Counters and `delay_ms` are numbers. Setting values are always strings, as the client sends them.
- There is no format version. New fields may be added at any time, and readers must ignore those they don't know. A field is never renamed or removed without the owner's approval, here and in the GUI repo.
- Strings escape `"` and `\` with a backslash and control characters as `\u00XX`. Other bytes are copied as they are.

| Call | stdout |
|---|---|
| `status` | `{"state":"RUNNING","transport":"udp","tun_ip":"10.8.0.2/24","tun_ip6":null,"server":"1.2.3.4","rx_packets":1200,"tx_packets":980,"dropped":0,"reconnects":0,"rx_bytes":1500000,"tx_bytes":98000,"since":"2026-12-18T09:30:05Z","protocol":3,"server_version":"0.9.6","key_exchange":"x25519mlkem768"}`: the fields of §4 in their order. `transport`, `since`, `protocol`, `server_version` and `key_exchange` are `null` while not RUNNING |
| `get <key>` | `{"key":"tunnel.kill_switch","value":"true"}` |
| `get` | `{"settings":{"server.ip":"203.0.113.10","server.tcp_port":"443",...}}` |
| `set`, `disconnect`, `fingerprint accept\|reject` | `{"ok":true}` |
| `import <bundle> ...` | `{"name":"alice","dir":"/etc/vpnclient"}`: the user's name from the bundle and the absolute folder |
| `--version` | `{"version":"0.9.6"}` |
| `keygen <out_path>` | `{"public_key":"ed25519 <base64>"}`: the line text mode prints |
| any error | `{"error":"<code>","text":"<free text or empty>"}` |

Error codes:

| Exit | `<code>` | `text` |
|---|---|---|
| 1 | the client's `ERR` code as it is: `unknown_key`, `invalid`, `rejected`, `busy`, `not_connected`, `no_pending_fingerprint`, `bad_command`, ... | the rest of the `ERR` line |
| 1 | `import_failed`, `keygen_failed` | the file and the reason |
| 2 | `no_access`: connect() failed with EACCES or EPERM | vpnctl's message |
| 2 | `not_running`: ENOENT or ECONNREFUSED | vpnctl's message |
| 2 | `usage`: wrong arguments, or an argument that can't be sent (empty, holds whitespace, too long) | empty for wrong arguments, which also print the usage text to stderr |
| 2 | `io`: anything else, e.g. a socket path that is too long, no reply within 10 s, the client closed the connection | vpnctl's message |

An unexpected failure inside vpnctl (out of memory) is exit 1 with `internal`.

Events from `watch`:

| Text | JSON |
|---|---|
| `state <STATE>` | `{"event":"state","state":"<STATE>"}` |
| `fingerprint <ip> SHA256:<b64>` | `{"event":"fingerprint","server":"<ip>","fingerprint":"SHA256:<b64>"}` |
| `transport <tcp\|udp> <reason>` | `{"event":"transport","transport":"<tcp\|udp>","reason":"<reason>"}` |
| `setting <key> applied` / `setting <key> rejected <reason>` | `{"event":"setting","key":"<key>","result":"applied\|rejected","reason":"<reason or empty>"}` |
| `reconnect <delay_ms> <reason>` | `{"event":"reconnect","delay_ms":<n>,"reason":"<reason>"}` |
| any other event, or one with missing fields | `{"event":"<first word>","text":"<the rest>"}` |

## 6. vpn-client command line

```
vpn-client [-c <config_path>] [-v]      # -v forces logging.level=debug
vpn-client --version                    # prints `vpn-client <version>`, needs no root
```

It runs in the foreground. Daemonizing is left to systemd (`config/vpn-client.service`, `05` §8).
