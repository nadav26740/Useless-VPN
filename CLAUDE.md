# CLAUDE.md

Instructions for Claude Code working in this repository.

## What this is

A Linux VPN written in C11, called useless-vpn. It has:
- a client (`vpn-client`) and its control tool (`vpnctl`)
- a server (`vpn-server`) and its admin tool (`vpnserverctl`)
- two shared static libraries: `vpn_common` (protocol, crypto, codecs, thread Bridge, LineServer) and `vpn_os` (TUN, netlink, nftables, sysctl, StateFile)

The GUI is deferred.

## Where things are

- `SRD/` holds the requirements and design: docs, diagrams and the implementation plan `SRD/TODO.md`. Never put code there. Change SRD files only to tick TODO boxes, or when the owner approves a design change.
- Code goes in `common/`, `os/`, `client/src/`, `server/src/`, `cli/` and `tests/`, as laid out in `SRD/docs/06-build-and-conventions.md` §1.
- `config/` holds the example configs and systemd units that the build installs.

## Source of truth, in this order

1. `SRD/docs/02-protocol.md`: the wire format. Byte-exact and normative.
2. `SRD/docs/01-decisions.md`: decisions already made with the owner. Don't change them silently.
3. `SRD/docs/03-client-architecture.md`, `SRD/docs/04-config-and-control.md`, `SRD/docs/05-os-integration.md`: how the client works. `SRD/docs/09-server-architecture.md`, `SRD/docs/10-server-config-and-admin.md`, `SRD/docs/11-server-os-integration.md`: how the server works.
4. `SRD/docs/06-build-and-conventions.md`: layout, CMake, coding style.
5. `SRD/docs/07-test-server.md` (server test mode), `SRD/docs/08-testing.md` (test plan).
6. Diagrams: `SRD/systemflow.mermaid` (protocol), `SRD/client/client-flow-full.mermaid`, `SRD/client/client-flow-summary.mermaid`, `SRD/client/uml/*.mermaid`, `SRD/server/server-flow-full.mermaid`, `SRD/server/server-flow-summary.mermaid`, `SRD/server/uml/*.mermaid`.

`client/client-flow.mermaid` is an older draft kept by the owner. It describes a superseded threading model. Ignore it.

If the docs disagree, the earlier item in the list wins. Report the conflict to the owner instead of guessing.

## How to work

- Follow `SRD/TODO.md` phase by phase, in order. Tick each box when its acceptance criteria pass.
- Build and test after every task:
  ```sh
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  ```
- End-to-end tests need root and network namespaces: `sudo tests/e2e/run.sh build` (client) and `sudo tests/e2e/run_server.sh build` (multi-client server). See `SRD/docs/08-testing.md`.
- Don't change the protocol, a decision or a public interface without asking the owner first. If a change is approved, update the matching doc in the same commit.
- Don't add dependencies beyond libuv, libsodium, libmnl, libnftnl and pthreads.
- Never log secret material (keys, DH secrets, plaintext packets). Zeroize secrets with `sodium_memzero`.

## Style in one paragraph

C11, tabs, Allman braces, Yoda comparisons (`NULL == p`, `0 > fd`). Functions are `PREFIX_PascalCase`, types are `snake_case_t`, macros are `UPPER_SNAKE`. Every public function has a doxygen header with `@param`, `@return` and failure cases. Objects are opaque structs with `PREFIX_Create` / `PREFIX_Destroy`. Interfaces are structs of function pointers plus `void* self`. Return 0 on success and a negative `vpn_err_t` on failure. Full rules and the prefix table are in `SRD/docs/06-build-and-conventions.md`.
