# CLAUDE.md

Instructions for Claude Code working in this repository.

## What this is

A Linux VPN in C++20, called useless-vpn. It has:
- a client (`vpn-client`) and its control tool (`vpnctl`)
- a server (`vpn-server`) and its admin tool (`vpnserverctl`)
- shared static libraries: `vpn_common` (protocol, crypto, TLS, codecs), `vpn_loop` (libuv wrappers, thread Bridge, LineServer) and `vpn_os` (TUN, netlink, nftables, sysctl, StateFile)

The GUI is in its own repo, [Useless-VPN-GUI](https://github.com/nadav26740/Useless-VPN-GUI), and uses `vpnctl --format=json`. The old C11 code is on `main` up to commit `3e1ec55`.

## Where things are

- `SRD/` holds the requirements and design: docs, diagrams and the plan `SRD/TODO.md`. Never put code there. Change SRD files only to tick TODO boxes, or when the owner approves a design change.
- The code layout is in `SRD/docs/06-build-and-conventions.md` §1.
- `config/` holds the example configs and systemd units that the build installs.

## Source of truth, in this order

1. `SRD/docs/02-protocol.md`: the wire format. Byte-exact and normative.
2. `SRD/docs/01-decisions.md`: decisions already made with the owner. Don't change them silently.
3. `SRD/docs/03`, `04`, `05`: how the client works. `SRD/docs/09`, `10`, `11`: how the server works.
4. `SRD/docs/06-build-and-conventions.md`: layout, CMake, C++ rules.
5. `SRD/docs/07-test-server.md` (server test mode), `SRD/docs/08-testing.md` (test plan, CI and releases), `SRD/docs/12-performance.md` (measurements), `SRD/docs/13-threat-model.md` (security goals and limits).

The diagrams (`*.mermaid`) describe the C++ version. Classes marked `<<planned, unit N>>` come with that unit. `client/client-flow.mermaid` is an older draft kept by the owner. Ignore it.

If the docs disagree, the earlier item in the list wins. Report the conflict to the owner instead of guessing.

## How to work

- Follow `SRD/TODO.md` stage by stage, in order. Tick each box when its unit is done.
- Build and test after every task:
  ```sh
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  cmake --build build --target tidy
  ```
- End-to-end tests need root and network namespaces. See `SRD/docs/08-testing.md`.
- Don't change the protocol, a decision or a public interface without asking the owner first. If a change is approved, update the matching doc in the same commit.
- Don't add dependencies beyond OpenSSL, libuv, libmnl, libnftables and pthreads.
- **Memory:** `std::unique_ptr` and containers own all dynamic memory. No raw `new`, `delete`, `malloc` or `free`.
- Never log secret material (keys, shared secrets, plaintext packets). Keep secrets in `SecretBytes`, which wipes itself.

## Style in one paragraph

C++20, tabs, Allman braces, Yoda comparisons (`nullptr == p`, `0 > fd`). Classes are `PascalCase`, functions and variables `snake_case`, constants `UPPER_SNAKE`, private members end in `_`. Every public function has a doxygen header with `@param`, `@return` and failure cases. Functions return `vpn::Err`, and no exception may leave a libuv callback. Full rules are in `SRD/docs/06-build-and-conventions.md` §4.
