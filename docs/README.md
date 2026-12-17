# useless-vpn documentation

These guides are for people who build, run and manage useless-vpn. The design and the wire protocol are in [`SRD/`](../SRD/docs/00-overview.md).

| Guide | Read it when you want to |
|---|---|
| [Install](install.md) | build from source, run the tests and install the binaries |
| [Server guide](server.md) | set up `vpn-server`, write `server.conf`, add and remove users, use `vpnserverctl` |
| [Client guide](client.md) | connect with `vpn-client`, import a bundle, use `vpnctl`, change settings while connected |
| [Docker (server)](docker.md) | build the server image and run it in a container |
| [Try it on one machine](try-locally.md) | run a server and a client on one Linux host, using a network namespace |
| [Troubleshooting](troubleshooting.md) | find out why something fails, and undo what a crashed run left behind |

## The parts

| Program | Runs on | Needs root | What it does |
|---|---|---|---|
| `vpn-server` | server | yes (drops to `process.user` after setup) | accepts clients, gives them addresses, NATs their traffic to the internet |
| `vpnserverctl` | server | access to the admin socket | shows status and sessions, adds and removes users, kicks a client |
| `vpn-client` | client | yes | connects to one server, sets up `tun0`, routes, DNS and the kill switch |
| `vpnctl` | client | access to the control socket | shows status, changes settings, imports bundles, makes keys |

## How a user gets connected

1. The server admin runs `vpnserverctl create_user alice`. The server writes `alice.bundle`, which holds alice's private key, the server's host key and a ready client config.
2. The admin copies the bundle to alice's machine over a secure channel, then deletes it on the server.
3. alice runs `vpnctl import alice.bundle`, then `vpn-client`.

The bundle carries the server's host key, so the first connect needs no fingerprint check. You can also set up a client without a bundle: see [Client without a bundle](client.md#7-client-without-a-bundle).

## Status

The client and the server are implemented and pass their unit tests. They also pass the end-to-end tests, which run them together as root in network namespaces on one machine: cleanup, crash recovery, the kill switch, NAT and user management. **They haven't been tested between real hosts yet**, and the rest of the full tests (stage 5 in `SRD/TODO.md`) is still open. Expect rough edges on a real host. Run with `-v` and keep the log when something fails.
