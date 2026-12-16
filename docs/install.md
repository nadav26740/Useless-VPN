# Install

useless-vpn runs on Linux only. You build it from source with CMake.

## 1. Prerequisites

| Requirement | Minimum | Debian / Ubuntu | Fedora |
|---|---|---|---|
| C++ compiler, make | g++ 13 or clang 17 | `build-essential` | `gcc-c++ make` |
| CMake | 3.20 | `cmake` | `cmake` |
| pkg-config | | `pkg-config` | `pkgconf` |
| libuv | 1.44 | `libuv1-dev` | `libuv-devel` |
| OpenSSL | 3.0 | `libssl-dev` | `openssl-devel` |
| libmnl | 1.0.4 | `libmnl-dev` | `libmnl-devel` |
| libnftables | 1.0 | `libnftables-dev` | `nftables-devel` |

Debian / Ubuntu:

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

Fedora:

```sh
sudo dnf install gcc-c++ make cmake pkgconf libuv-devel openssl-devel libmnl-devel nftables-devel
```

Install the `-dev` / `-devel` packages, not just the runtime libraries. Many systems already ship `libssl.so`, `libmnl.so` and `libnftables.so`, but the build also needs the headers and the `.pc` files. Check that pkg-config finds all four:

```sh
for p in libuv openssl libmnl libnftables; do echo -n "$p: "; pkg-config --modversion $p; done
```

If one is missing, `cmake` stops at configure time with `Package '<name>' not found`.

The kernel needs the TUN driver (`/dev/net/tun`) and nftables. Both are standard on current distributions.

## 2. Build

For use, build in Release mode:

```sh
cmake -S . -B build-release -DCMAKE_BUILD_TYPE=Release
cmake --build build-release -j
```

The binaries end up in:

| Binary | Path |
|---|---|
| `vpn-server` | `build-release/server/vpn-server` |
| `vpn-client` | `build-release/client/vpn-client` |
| `vpnctl` | `build-release/cli/vpnctl` |
| `vpnserverctl` | `build-release/cli/vpnserverctl` |

A Debug build (`-DCMAKE_BUILD_TYPE=Debug`) turns on AddressSanitizer and UndefinedBehaviorSanitizer, and adds the server's test flags (`--no-root`, `--no-tun` and others, see [`SRD/docs/07-test-server.md`](../SRD/docs/07-test-server.md)). It is slower, and Release builds reject those flags.

## 3. Run the tests

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
```

The unit tests need no root (a few skip themselves without it). The end-to-end tests need root, `python3` and a build in `build`. They run in temporary network namespaces and don't change the host's network:

```sh
sudo tests/e2e/run.sh
sudo tests/e2e/run_server.sh
```

The loopback test comes with stage 5. The ProVerif models run only when `proverif` is installed. The fuzz targets need clang and `-DVPN_FUZZ=ON`. See [`SRD/docs/08-testing.md`](../SRD/docs/08-testing.md) for the whole test plan.

## 4. Install

```sh
sudo cmake --install build-release
```

This copies the four binaries to `/usr/local/bin`. Use `--prefix /some/dir` to install somewhere else. If you do, change the paths in the systemd units too.

The install doesn't copy configs or systemd units yet (unit 19 in `SRD/TODO.md`). Take them from `config/`:

| File | Copy to | Used by |
|---|---|---|
| `config/server.conf.example` | `/etc/vpnserver/server.conf` | server |
| `config/vpn-server.service` | `/etc/systemd/system/` | server |
| `config/client.conf.example` | `/etc/vpnclient/client.conf` (only without a bundle) | client |
| `config/vpn-client.service` | `/etc/systemd/system/` | client |

Then follow the [server guide](server.md) or the [client guide](client.md).

## 5. Uninstall

Stop the services first, so they undo their network changes:

```sh
sudo systemctl disable --now vpn-server vpn-client 2>/dev/null
sudo rm -f /usr/local/bin/{vpn-server,vpnserverctl,vpn-client,vpnctl}
sudo rm -f /etc/systemd/system/vpn-{server,client}.service
sudo systemctl daemon-reload
```

`/etc/vpnserver` and `/etc/vpnclient` hold keys. Delete them only when you don't need those keys any more.
