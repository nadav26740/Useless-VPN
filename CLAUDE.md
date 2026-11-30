# CLAUDE.md

Instructions for Claude Code working in this repository.

## What this is

A Linux VPN written in C11: a client (`vpn-client`), its control tool (`vpnctl`), a shared protocol library (`vpn_common`) and a minimal test server (`vpn-test-server`). The real server is out of scope for now.

## Source of truth, in this order

1. `docs/02-protocol.md`: the wire format. Byte-exact and normative.
2. `docs/01-decisions.md`: decisions already made with the owner. Don't change them silently.
3. `docs/03-client-architecture.md`, `docs/04-config-and-control.md`, `docs/05-os-integration.md`: how the client works.
4. `docs/06-build-and-conventions.md`: layout, CMake, coding style.
5. `docs/07-test-server.md`, `docs/08-testing.md`: test server and test plan.
6. Diagrams: `systemflow.mermaid` (protocol), `client/client-flow-full.mermaid`, `client/client-flow-summary.mermaid`, `client/uml/*.mermaid`.

`client/client-flow.mermaid` is an older draft kept by the owner. It describes a superseded threading model. Ignore it.

If the docs disagree, the earlier item in the list wins. Report the conflict to the owner instead of guessing.

## How to work

- Follow `TODO.md` phase by phase, in order. Tick each box when its acceptance criteria pass.
- Build and test after every task:
  ```sh
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug
  cmake --build build -j
  ctest --test-dir build --output-on-failure
  ```
- End-to-end tests need root and network namespaces: `sudo tests/e2e/run.sh` (see `docs/08-testing.md`).
- Don't change the protocol, a decision or a public interface without asking the owner first. If a change is approved, update the matching doc in the same commit.
- Don't add dependencies beyond libuv, libsodium, libmnl, libnftnl and pthreads.
- Never log secret material (keys, DH secrets, plaintext packets). Zeroize secrets with `sodium_memzero`.

## Style in one paragraph

C11, tabs, Allman braces, Yoda comparisons (`NULL == p`, `0 > fd`). Functions are `PREFIX_PascalCase`, types are `snake_case_t`, macros are `UPPER_SNAKE`. Every public function has a doxygen header with `@param`, `@return` and failure cases. Objects are opaque structs with `PREFIX_Create` / `PREFIX_Destroy`. Interfaces are structs of function pointers plus `void* self`. Return 0 on success and a negative `vpn_err_t` on failure. Full rules and the prefix table are in `docs/06-build-and-conventions.md`.
