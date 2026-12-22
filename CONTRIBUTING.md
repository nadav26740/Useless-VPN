# Contributing to useless-vpn

Thanks for helping. This page says how to report a problem, propose a change and send a pull request. Everyone taking part agrees to the [Code of Conduct](CODE_OF_CONDUCT.md).

## Report a security problem privately

Don't open a public issue for a vulnerability. Follow [`SECURITY.md`](SECURITY.md) instead.

## Report a bug or ask for a feature

Open an [issue](https://github.com/nadav26740/Useless-VPN/issues/new/choose) and pick the bug report or the feature request form. Search the open and closed issues first.

In a bug report, never paste a private key (`client_key`, `host_key`), a user bundle or packet contents. Remove any public addresses you don't want to show.

## Talk first about these changes

Open an issue and wait for the maintainer's answer before writing code for:

- **the wire protocol.** [`SRD/docs/02-protocol.md`](SRD/docs/02-protocol.md) is byte-exact and normative. A client and a server built from different commits must still agree.
- **a recorded decision** in [`SRD/docs/01-decisions.md`](SRD/docs/01-decisions.md), such as the choice of TLS 1.3 or the data-path design.
- **a public interface:** a command-line option, a `vpnctl` or `vpnserverctl` command, its output, a config key or a file format.
- **a new dependency.** The project uses only OpenSSL, libuv, libmnl, libnftables and pthreads.

A small bug fix, a test or a docs fix needs no issue first.

## How the repository is laid out

- `common/`, `loop/`, `os/`: the shared libraries `vpn_common` (protocol, crypto, TLS, codecs), `vpn_loop` (libuv wrappers) and `vpn_os` (TUN, netlink, nftables, sysctl).
- `client/`, `server/`, `cli/`: `vpn-client`, `vpn-server`, `vpnctl` and `vpnserverctl`.
- `tests/`: unit, integration, install, load, fuzz, compatibility, end-to-end, server image and ProVerif tests, and the benchmarks.
- `Dockerfile`, `docker/`: the server image. `.github/`: CI and releases.
- `config/`: example configs, systemd units and the polkit rule that the build installs.
- `docs/`: user guides. `SRD/`: the requirements, the design and the plan ([`SRD/TODO.md`](SRD/TODO.md)).

The full layout is in [`SRD/docs/06-build-and-conventions.md`](SRD/docs/06-build-and-conventions.md) §1. The `SRD/` files describe what the code must do. A pull request changes them only together with a design change the maintainer approved in its issue.

## Set up a build

You need Linux, g++ 13 or clang 17 (or newer), CMake 3.20 and the development packages of libuv, OpenSSL 3, libmnl and libnftables. On Debian or Ubuntu 24.04:

```sh
sudo apt install build-essential cmake pkg-config libuv1-dev libssl-dev libmnl-dev libnftables-dev
```

The README lists the [prerequisites](README.md#prerequisites) for other distributions.

## Build and test

Run all four before you open a pull request. The Debug build turns on AddressSanitizer and UndefinedBehaviorSanitizer, and treats warnings as errors.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
cmake --build build -j
ctest --test-dir build --output-on-failure
cmake --build build --target tidy
```

These need no root. If you change the data path, the TUN device, routes or nftables, also run the root tests in network namespaces:

```sh
sudo ctest --test-dir build -L root --output-on-failure
sudo tests/e2e/run.sh
sudo tests/e2e/run_server.sh
```

If you change the protocol, the login or a file format, also check that v0.5.0, which speaks only protocol version 2, still works with your build. CI does the same:

```sh
tests/compat/build_old.sh v0.5.0 build-old
tests/compat/run.sh build build-old/build
sudo tests/e2e/run_compat.sh build build-old/build
```

If you change the `Dockerfile` or `docker/`, build the image and run `tests/docker/run.sh <image> build`, which needs Docker.

GitHub runs all of this on a pull request. A push to a branch runs only the jobs that its changes can affect, chosen by `.github/scripts/select-jobs.sh`. When a job starts to use other files, change its rule there in the same commit.

[`SRD/docs/08-testing.md`](SRD/docs/08-testing.md) describes every test, the fuzz targets and the ProVerif models. Add or update a test for each behavior you change. A bug fix comes with a test that failed before the fix.

## Code style

The full rules are in [`SRD/docs/06-build-and-conventions.md`](SRD/docs/06-build-and-conventions.md) §4. In short:

- C++20, tabs, Allman braces, at most 100 columns.
- Constants on the left in comparisons: `nullptr == p`, `0 > fd`.
- `PascalCase` classes, `snake_case` functions and variables, `UPPER_SNAKE` constants, and a trailing `_` on private members.
- `std::unique_ptr` and standard containers own all dynamic memory. No raw `new`, `delete`, `malloc` or `free`.
- Functions return `vpn::Err`, and the caller checks it. No exception may leave a libuv callback.
- Keep keys and other secrets in `SecretBytes`. Never log keys, shared secrets or packet contents.
- Every public function has a doxygen header with `@param`, `@return` and its failure cases. Comments inside a function explain why, not what.

The `tidy` target runs clang-tidy with the repository's `.clang-tidy`, which checks much of this.

## Commits and pull requests

1. Fork the repository and create a branch from `main`, for example `fix/udp-rekey-timer` or `feat/vpnctl-json`.
2. Keep one topic per pull request. Unrelated changes go in their own pull requests.
3. Write the commit subject as a short summary, starting with the area when it helps (`CI: ...`, `Release: ...`, `server: ...`). In the body, say what changed and why.
4. Update the docs that describe what you changed: the user guides in `docs/`, the README, and the `SRD/` file if the change was approved there.
5. Open the pull request against `main` and fill in the template. CI must pass before it is merged.

## License

useless-vpn is under the [Apache License 2.0](LICENSE). By sending a contribution you agree that it is licensed under the same terms, as section 5 of the license says.
