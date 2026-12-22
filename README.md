# pq-bolt-noise

The BOLT 8 transport handshake with its three Diffie-Hellman steps replaced
by KEM operations. It follows the
[Noise ML-KEM draft](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md)'s
`X1Kmlkem`, the KEM form of the XK pattern Lightning uses today, and is
hybrid throughout: the mandatory suite is ML-KEM-768 with P-521.

This is a research implementation of a draft. No version byte is assigned,
the protocol has no full security proof, and it has had no outside review.
Don't run a node on it.

## Why

[BOLT 8](https://github.com/lightning/bolts/blob/master/08-transport.md) is
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. Its three acts mix three
Diffie-Hellman results (`es`, `ee`, `se`) into a chaining key, and everything
after that is symmetric. An attacker that records a handshake today and
later solves the discrete logarithm problem recovers the transport keys,
every message on the link and the identity of the initiator.

A KEM isn't a drop-in for Diffie-Hellman. Only the owner of a public key can
decapsulate, and only the encapsulating side picks the secret, so each
Diffie-Hellman result becomes a ciphertext that travels one way. `es` and
`ee` carry over directly. `se` doesn't: the responder can't encapsulate to
the initiator's static key until act three delivers it. So there's a fourth
act:

```text
X1Kmlkem:
  <- s
  ...
  -> e, skem
  <- ekem
  -> s
  <- skem
```

The `<- s` above the dots is the responder's static key, which the initiator
knows before it connects, as in BOLT 8. On the wire the acts are:

```text
act 1  ->  version | ephemeral pk | ct to responder's static key | tag
act 2  <-  version | ct to initiator's ephemeral key | tag
act 3  ->  version | encrypted static pk of initiator | tag
act 4  <-  version | encrypted ct to initiator's static key | tag
```

The responder can send act four and its own `init` in one flight, so the
extra act costs no round trip before the responder's first message and half
a round trip before the initiator's. The initiator is authenticated by its
first transport message, its `init`. Until then the responder's flight is not
forward secret against someone who impersonated the initiator and later
learns its static key. Only `init` is ever in it, since BOLT 1 has a node
wait for its peer's `init` before it sends anything else.

Everything symmetric is BOLT 8's, byte for byte.

## What was chosen

| Choice | Why | Record |
|---|---|---|
| The KEM form of XK, not XK plus an ephemeral KEM exchange (Noise HFS) | HFS keeps three acts, but only confidentiality becomes post-quantum; authentication stays on the curve | [ADR-001](docs/adr/001-pqxk-four-acts.md) |
| The Noise ML-KEM draft's pattern, act order and names | It's the Noise project's own, and it has test vectors | [ADR-002](docs/adr/002-noise-draft-x1kmlkem.md) |
| The draft's hybrid layout, with packed P-521 points instead of x-only | Same 66 bytes, keeps the parity of y. Not interoperable with the draft's `P521`, so the suites are named `P521packed` | [ADR-003](docs/adr/003-draft-hybrids-packed-p521.md) |
| `ML-KEM-768+P521packed` is mandatory, and the transport key is not the onion key | Hybrid at every step; each key rotates on its own schedule | [ADR-004](docs/adr/004-mandatory-hybrid-separate-keys.md) |

The KEM is a parameter: the handshake takes a small `KEM` interface and never
names a scheme. `FromScheme` adapts any `kem.Scheme` from
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx), and the `hybrid` package
holds the draft's hybrids over [libp521](https://github.com/Roasbeef/libp521).
The KEM's name is part of the protocol name, so each suite derives its own
keys.

## Sizes

Selected rows from `make sizes`, in bytes. `P` is the public key and `C` the
ciphertext; the acts are `1+P+C+16`, `1+C+16`, `1+P+32` and `1+C+32`.

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| **ML-KEM-768+P521packed** (mandatory) | 1,250 | 1,154 | 2,421 | 1,171 | 1,283 | 1,187 | 6,062 |
| ML-KEM-1024+P521packed | 1,634 | 1,634 | 3,285 | 1,651 | 1,667 | 1,667 | 8,270 |
| ML-KEM-512 | 800 | 768 | 1,585 | 785 | 833 | 801 | 4,004 |
| ML-KEM-768 | 1,184 | 1,088 | 2,289 | 1,105 | 1,217 | 1,121 | 5,732 |
| ML-KEM-1024 | 1,568 | 1,568 | 3,153 | 1,585 | 1,601 | 1,601 | 7,940 |
| Kaiburr-1792 | 2,720 | 3,072 | 5,809 | 3,089 | 2,753 | 3,105 | 14,756 |

A handshake happens once per connection, and P-521 adds 330 bytes to
ML-KEM-768's total.

## Use

```go
params, _ := pqnoise.NewParams(1, pqnoise.FromScheme(kem.MLKEM768))

initiator, _ := pqnoise.NewMachine(params, true, initKey, respKey.Public(), rand.Reader)
responder, _ := pqnoise.NewMachine(params, false, respKey, nil, rand.Reader)

act1, _ := initiator.GenActOne()
_ = responder.RecvActOne(act1)
act2, _ := responder.GenActTwo()
_ = initiator.RecvActTwo(act2) // The responder is authenticated.
act3, _ := initiator.GenActThree()
_ = responder.RecvActThree(act3)
act4, _ := responder.GenActFour()
_ = initiator.RecvActFour(act4)

_ = initiator.WriteMessage(&conn, []byte("init from initiator"))
msg, _ := responder.ReadMessage(&conn)
peer, _ := responder.RemoteStatic() // Only now is the initiator authenticated.
```

This is `Example` in `example_test.go` with the error checks folded away. For
the mandatory suite, pass `hybrid.MLKEM768P521` in place of
`pqnoise.FromScheme(kem.MLKEM768)` and derive the static keys with its
`DeriveKeyPair`. Reading acts off a connection, timeouts and a `net.Conn`
wrapper are left to the caller.

## Formal Verification & Testing

| Tool | What it shows | What it doesn't |
|---|---|---|
| Go tests | Every scheme completes; altered, truncated, reordered and forged acts are rejected; four of the Noise draft's X1Kmlkem vectors and BOLT 8's message encryption vectors are reproduced; 99.7% statement coverage of the handshake package, and two fuzz targets | No one else has consumed this repository's own vectors |
| [ProVerif](docs/formal/proverif/README.md) | Mutual authentication, secrecy, forward secrecy and initiator identity hiding, with broken variants that fail | Symbolic: every primitive is ideal |
| [EasyCrypt](docs/formal/easycrypt/README.md) | The initiator's transport keys at acceptance are indistinguishable from random, for ML-KEM alone, from its IND-CCA security and two HKDF assumptions | One session per side, classical adversary; doesn't apply as stated to the mandatory suite, since P-521 key generation can reject a seed; nothing on authentication, forward secrecy or the responder's keys |
| [Lean](docs/formal/lean/README.md) | Correctness, transcript agreement and rejection of altered acts, over abstract primitives; the model replays the Go vectors byte for byte | No security property |
| [Goose](docs/formal/goose/README.md) | Five Go function bodies meet their specs | The act functions aren't proven yet |
| [VCVio](docs/formal/vcvio/README.md) | Three of the EasyCrypt proof's eight game steps, restated in Lean | The bound isn't a theorem there yet |

None of this is a security proof of the protocol. Post Quantum Noise proves
its patterns in a computational model, but this spec departs from the paper
in a few places the [spec](docs/spec/pq-transport.md#choices-the-source-does-not-settle)
lists, and nobody has checked that the proof carries over. The KEM code has
had no constant-time audit, and secrets aren't zeroized.

## Open questions

- **Connecting by node id.** The initiator needs the responder's 1,250-byte key
  before act one, and a URI can't carry that. The plan is to move to the
  draft's `X1X1mlkem` with `psk0`, so `node_id@host:port` is enough: the
  responder sends its key, but only to a peer that knows its id
  ([ADR-005](docs/adr/005-connect-by-node-id.md), not implemented). Still open
  is whether the id hashes the node's identity keys or its transport key.
- **Negotiation.** The version byte is unassigned, and how a node that speaks
  both BOLT 8 and this picks between them isn't specified.
- **Denial of service.** Act one costs the responder a decapsulation before
  anything is authenticated.

The full list, with the issue that tracks each, is on the
[open questions page](docs/wiki/open-questions.md).

## Documents

- [Specification](docs/spec/pq-transport.md): the draft wire format.
- [Decision records](docs/adr/README.md) and the [design draft](docs/design.md).
- [Wiki overview](docs/wiki/overview.md) and the [index](docs/index.md) of
  every document.
- [Handoff](docs/next.md): where things stand and what's next.

Siblings: [pq-sphinx](https://github.com/Roasbeef/pq-sphinx) (onion routing,
and the KEMs used here),
[pq-lightning-gossip](https://github.com/Roasbeef/pq-lightning-gossip) (how a
node's KEM keys are announced) and
[pq-lightning-channels](https://github.com/Roasbeef/pq-lightning-channels).

## Checks

```sh
make check      # gofmt, vet, race tests, coverage, docs; needs only Go
make fuzz       # the two fuzz targets
make sizes      # the act size table
make proverif   # the symbolic model (ProVerif 2.05)
make lean       # the Lean model (elan)
make easycrypt  # the key secrecy proof (EasyCrypt)
make goose PERENNIAL=<checkout>   # the Go body proofs
make vcvio      # the VCVio workspace
```

`make proverif-shared-key` runs a joint model of this handshake and the onion
under one KEM key, about nine minutes. The protocol uses separate keys, so
it analyses a configuration that isn't used.

## License

MIT. See [LICENSE](LICENSE).
