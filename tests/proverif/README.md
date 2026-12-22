# ProVerif models of the login

A symbolic model of the login, the first UDP keys and the UDP rekey (`SRD/docs/02-protocol.md`
§4 and §7), checked with [ProVerif](https://bblanche.gitlabpages.inria.fr/proverif/) 2.05.
The goals it checks are G1–G8 in `SRD/docs/13-threat-model.md`. Run alone, a model takes
between a few seconds and about a minute.

The server knows protocol versions 3 and 2. New clients, which offer both, and old ones, which offer
only 2, run side by side with the same key. `login.pv` shows that a new client always gets version 3,
and that both sides agree on the version and on the contents of HELLO (G16). It also shows that a
client that offers X25519MLKEM768 gets it.

| File | Attacker | Every query must be |
|---|---|---|
| `login.pvl` | Shared part: crypto, client and server | (no queries) |
| `login.pv` | Active network attacker who knows every public key and owns an authorized key | true |
| `login_fs.pv` | The same, and both long-term keys are stolen after the sessions end | true |
| `login_pq.pv` | The same as `login_fs.pv`, and it gets a quantum computer that breaks X25519 after the sessions end (G15) | true |
| `login_rekey.pv` | As `login.pv`, and the client's key-0 UDP keys leak after the rekey | true |
| `login_hiding.pv` | As `login.pv`, except the honest client's public key is not given out | true |
| `login_reach.pv` | Sanity: every event can happen | **false** |
| `login_pq_reach.pv` | Sanity: that quantum computer does break a client that offers only X25519 | **false** |

`login_reach.pv` is there because a security query also holds when its event can never happen.
ProVerif shows that an event is reachable by refuting "it never happens", so those results must
be false.

The models were also checked against broken variants, by hand. A client that skips the
host-key check fails G1, G3 and G8, and a server that skips the client's CertificateVerify fails
G2. If the ALPN offer is left out of the
transcript, the query that a new client gets version 3 fails. A client signature without the transcript still passes: it is only ever sent encrypted to
the pinned server, so the attacker never sees one it could replay.

## Running

Install ProVerif (`opam install proverif`; it needs `libgtk2.0-dev`). CMake finds it on the
PATH, or give it with `-DPROVERIF=$HOME/.opam/default/bin/proverif`. CMake joins `login.pvl`
with each `login*.pv` into the build directory, and adds one CTest test per model:

```sh
cmake -S . -B build
ctest --test-dir build -L proverif --output-on-failure
```

Without CMake: `cat login.pvl login.pv > /some/dir/login_all.pv && proverif /some/dir/login_all.pv`.

## What the model leaves out

- **TLS 1.3 is abstracted** to a Diffie-Hellman exchange, a key schedule bound to both hellos,
  encrypted certificates and CertificateVerify signatures over the transcript. Finished messages,
  cipher negotiation, HelloRetryRequest and the TLS key update are left out.
  ALPN is modelled as part of the transcript.
  TLS 1.3 itself has been analysed in depth elsewhere; the model checks how useless-vpn uses it.
- **ML-KEM-768** is an ideal key encapsulation, and X25519MLKEM768 one function of both shared
  secrets. The server allows both groups.
- **X25519** is an ideal Diffie-Hellman group. The code's check that refuses an all-zero shared
  secret is not modelled.
- **One honest client key and one server key.** Each runs an unbounded number of sessions in
  parallel. The attacker owns one more authorized key and can make any number of their own.
- **The host-key check** is shown with a known_hosts entry already present. A missing entry ends
  the handshake at the same point as a different key, before the client sends its certificate.
- **One UDP rekey per session**, and the server is modelled sending under the new key at once.
  The grace window, key_id wrap-around, counters and the replay window are not modelled; the replay
  window has its own unit tests and fuzz target.
- **The rekey agreement query** (in `login.pv`) runs with the server answering REKEY only in the
  honest client's sessions (`attacker_rekey` false). Otherwise it doesn't terminate: in its own
  sessions the attacker can send any term as its X25519 share. Nothing is lost, because there
  the server's only rekey output is `g^yr` for a fresh `yr`, under keys the attacker already
  knows. The secrecy models keep the full rekey.
- **Identity hiding** is checked as secrecy of the client's public key (`login_hiding.pv`). That
  assumes the attacker doesn't already know the key from elsewhere: telling two known keys apart
  is not checked. The other models give the attacker every public key, so that authentication
  doesn't rest on the key being secret.
- **HELLO and WELCOME** are abstract: one term for the offer, and a function of it for the server's
  choices. The field format has its own unit tests and fuzz target.
- **Availability** is not modelled: an active attacker can always drop messages.
