# Security

## Reporting a vulnerability

Please report security problems privately, not in a public issue: use the
[**Report a vulnerability**](https://github.com/nadav26740/Useless-VPN/security/advisories/new)
form on the repository's Security tab. Only you and the maintainer see the report. Include the
version or commit, what an attacker can do, and the steps to reproduce it.

The fix is worked out with you in a draft security advisory, which is published, with a CVE when
one is warranted, once a fixed version is out.

Only the newest release and the newest commit of `main` are supported. The old C version (on `main`
up to commit `3e1ec55`) is not.

## What useless-vpn protects

- **Content:** tunnel traffic is encrypted and authenticated. TCP uses TLS 1.3, and UDP uses
  AES-256-GCM with keys exported from TLS and renewed by an X25519 rekey every 300 s.
- **Both ends are authenticated:** the server by a host key pinned on the client (from the bundle,
  or trust on first use with a fingerprint prompt), and the client by an Ed25519 key listed in the
  server's `authorized_clients`.
- **Forward secrecy:** stealing a long-term key later doesn't reveal traffic recorded earlier.
- **Replays** are dropped: a 64-bit counter and a 2048-packet window on UDP, and TLS on TCP.
- **Client identity:** the client shows its key only to a server that passed the host-key check.
- **Leaks:** IPv6 is routed through the tunnel or blocked, and an optional kill switch blocks
  everything else, also while reconnecting.

The full threat model, with the attackers considered, the known limits and how each goal is
checked, is in [`SRD/docs/13-threat-model.md`](SRD/docs/13-threat-model.md).

## Not protected

- That you use a VPN. The protocol is recognisable, and packet sizes and timing are not hidden.
- Availability against an attacker on the network path, who can always drop packets.
- The very first connect without a bundle, if you accept the fingerprint without comparing it.
- Anyone with root on the client or the server.
- A quantum computer used during the login: host and client keys are Ed25519, which it could forge.
- Recorded traffic of sessions without post-quantum key exchange. With OpenSSL 3.5 or later on both
  sides, traffic recorded today stays secret from a later quantum computer (`X25519MLKEM768`).
  Otherwise the default, `post_quantum = optional`, uses X25519 only. `vpnctl status` shows which one
  a session has, and `post_quantum = required` refuses anything weaker.

## How it is checked

- `tests/proverif/`: ProVerif models of the login and the UDP rekey (authentication, secrecy,
  forward secrecy, identity hiding).
- `tests/fuzz/`: a libFuzzer target for every parser of untrusted input. Their saved inputs also
  run in the normal test suite.
- Unit tests run under AddressSanitizer and UndefinedBehaviorSanitizer, and the code is checked by
  clang-tidy.

## Handling keys

- `client_key` and the server's `host_key` are 32-byte Ed25519 seeds, owned by root, mode 0600.
  The programs refuse looser permissions.
- A bundle from `vpnserverctl create_user` contains the user's private key. Copy it to the client
  over a secure channel, import it with `vpnctl import`, then delete it on the server.
- To revoke a user, run `vpnserverctl delete_user <name>`. Their live session ends at once.
- Secrets are kept in memory that is wiped after use, and are never written to logs.
