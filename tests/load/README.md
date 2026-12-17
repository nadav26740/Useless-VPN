# The 100-client test

`load_clients` starts the real `vpn-server` in test mode (`--no-root --no-tun`) and runs many clients against it from one thread. The clients speak the protocol themselves, so no TUN device and no root are needed. Client *i* connects from 127.0.0.(2 + *i*), so the server sees one source address per client. The test plan is in `SRD/docs/08-testing.md` §2c, and the results are in `SRD/docs/12-performance.md`.

It goes through these phases:

1. **Handshake limits (G13):** 6 idle connections from one address (5 are taken, the 6th is closed before TLS), then 20 from different addresses (16 are taken, 4 are closed).
2. **Logins:** every client logs in over TLS, gets TUN_CONFIG, registers UDP and gets a UDP_PROBE_PONG. At most 8 log in at a time, and a refused client retries after 500 ms.
3. **max_clients:** the server's `max_clients` is the number of clients, so one more client is closed before TLS.
4. **Soak:** every client pings the server's tunnel address through its session and rekeys once.
5. **Shutdown:** `vpnserverctl shutdown`. Every client must get CLOSE SHUTDOWN, and the server must exit with 0.

It prints a PASS or FAIL line per check, then the login times, ping round trips, and the server's memory and CPU. It exits with 0 when every check passed, 1 when one failed, 2 for a usage error, and 77 (skipped) in a build whose `vpn-server` has no test mode.

## Running it

`ctest` runs a short version on every Debug build: 20 clients and a 10 s soak (label `load`):

```sh
ctest --test-dir build -L load --output-on-failure
```

The full test, 100 clients with a 60 s soak:

```sh
build/tests/load_clients
```

For numbers worth recording, use a build with the test mode but without the sanitizers, optimized like Release:

```sh
cmake -S . -B build-load -DCMAKE_BUILD_TYPE=Debug -DVPN_SANITIZERS=OFF -DCMAKE_CXX_FLAGS_DEBUG="-O2 -g"
cmake --build build-load -j --target load_clients
build-load/tests/load_clients
```

## Options

| Option | Default | Meaning |
|---|---|---|
| `--clients N` | 100 | clients to log in, 1–249 |
| `--soak S` | 60 | seconds of pings after the logins |
| `--workers N` | 2 | server worker threads, 1–16 |
| `--pings N` | 10 | pings per second per client, 1–1000. Above about 100 the tool can't keep up |
| `--server PATH` | this build's | a `vpn-server` with the test mode |
| `--ctl PATH` | this build's | `vpnserverctl` |
| `--keep` | off | keep the server's log and config in `/tmp/load_clients-<pid>` |

The server runs from a temporary folder with its own keys, config and admin socket. It is stopped when the tool exits, and the kernel kills it if the tool is killed (`PR_SET_PDEATHSIG`), so a ctest timeout leaves no server behind. The folder is deleted at the end. A run killed with SIGKILL can't delete it, so each run first deletes the folders of earlier runs whose process is gone; it knows them by the `load_clients.pid` file inside and touches no other folder. Nothing else is changed, unless `--keep` copies the log out.
