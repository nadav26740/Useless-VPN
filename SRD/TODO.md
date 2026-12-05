# TODO: C++20 rewrite

The rewrite runs in stages on the branch `cpp20`. A unit is done when its tests pass, the build has no warnings, `ctest` is green under ASan and UBSan, and `clang-tidy` is clean. The next stage starts only when the whole stage is merged and passes.

## Stage 0: foundation
- [x] CMake, test harness, `.clang-tidy`, base library, libuv wrappers, updated docs

## Stage 1: shared library and OS access
- [x] 1 Plumbing: `log`, `ini`, `bridge`, `state_file`
- [x] 2 Keys and bundles: `keyfile`, `bundle`, `vpnctl keygen` and `import`
- [x] 3 UDP packets: `buffer`, `framing`, `replay`, `keys`, `packet`
- [x] 4 Control protocols: `tun_config`, `control_msg`, `line_proto`, `line_server`
- [x] 5 TLS session: `tls_cert`, `tls_session`
- [x] 6 OS access: `tun`, `netlink`, `sysctl`, `nft`, `privilege`

## Stage 2: server and client parts
- [x] 7 Session registry: `session_registry`, `address_pool`, `rate_limiter`
- [x] 8 Server config and users: `server_settings`, `authorized`, `user_manager`
- [x] 9 Server data path: `tun_router`, `client_receiver`, `server_sender`, `udp_steering`, `handover`
- [x] 10 Client config: `settings`, `known_hosts`, `backoff`, `prompt`
- [x] 11 Network setup, client and server

## Stage 3: sessions, client engine, security
- [x] 12 Server sessions: `acceptor`, `server_session`, `session_control`, `sweeper`
- [ ] 13 Client engine
- [ ] 14 Fuzzing
- [ ] 15 `SECURITY.md`, threat model, ProVerif login model, updated diagrams

## Stage 4: programs
- [ ] 16 Server program and `vpnserverctl`
- [ ] 17 Client program and `vpnctl`

## Stage 5: full tests
- [ ] 18 Loopback test, no root
- [ ] 19 End-to-end tests, systemd install rules
- [ ] 20 100-client test and `SRD/docs/12-performance.md`

## Deferred
- [ ] GUI: it will use the client control-socket protocol (`SRD/docs/04-config-and-control.md` §4)
