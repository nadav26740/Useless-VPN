# Fuzz targets

One libFuzzer target per parser of untrusted input (`SRD/docs/08-testing.md`).

| Target | Parser | Property checked |
|---|---|---|
| `framer` | `TcpFramer` | Same frames and same failure point as a reference parser, for any cut of the stream |
| `control_msg` | `ctrl::decode` | A decoded message encodes back to the same bytes |
| `control_msg_v3` | `ctrl::decode` in protocol version 3, with the fields of HELLO and WELCOME | Legal values; encoding and decoding again gives the same message; unknown messages are reported, not refused |
| `tun_config` | TUN_CONFIG payload | Legal values; encodes back to the same bytes |
| `packet` | `pull_session_id`, `PacketCodec::open` | A sealed packet opens exactly when its header and body are untouched |
| `replay` | `ReplayWindow` | Agrees with a model that remembers every counter |
| `line_proto` | `line::Reader` and field helpers | Lines are the bytes up to each newline; only an over-long line stops the reader |
| `ini` | `ini::Document`, client and server settings | A parsed document writes back as text that parses the same |
| `keys` | bundles, known_hosts lines, base64 keys | Whatever parses writes back as text that parses the same |
| `authorized` | `AuthorizedClients::parse` | No crash; a failure has a reason |
| `offload` | virtio-net headers, `GsoSplitter`, `Coalescer` | Every segment has right checksums; whatever is joined splits back into the same segments |
| `ip_routing` | `source_is_own`, `destination_slot` | Only IPv4 or IPv6 packets match; the server's `.1` is never a client |

## Regression tests (any compiler)

The normal build replays every file in `corpus/<target>` once, as the CTest test `fuzz.<target>`:

```sh
ctest --test-dir build -L fuzz
```

## Fuzzing (clang++)

```sh
cmake -S . -B build/fuzz -DCMAKE_CXX_COMPILER=clang++ -DVPN_FUZZ=ON -DVPN_BUILD_TESTS=OFF \
      -DCMAKE_BUILD_TYPE=Debug
cmake --build build/fuzz -j
mkdir -p build/fuzz/work/framer
build/fuzz/tests/fuzz/fuzz_framer -max_total_time=600 -artifact_prefix=build/fuzz/ \
      build/fuzz/work/framer tests/fuzz/corpus/framer
```

New inputs go to the first directory, so `corpus/` keeps only the seeds. When a target fails, fix
the bug and copy the saved input into `corpus/<target>/regression_<what>`, so the replay test keeps
checking it.
