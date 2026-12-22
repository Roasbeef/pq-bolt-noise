# pq-bolt-noise

The BOLT 8 transport handshake with its three Diffie-Hellman steps replaced
by KEM operations. It follows the
[Noise ML-KEM draft](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md)'s
`X1X1psk0+mlkem`, so a node is reached with a 32-byte hash of its key, and is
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
Diffie-Hellman result becomes a ciphertext that travels one way. The KEM form
of XK encapsulates to the responder's static key in act one, so the initiator
needs that key first, and at 1,250 bytes it doesn't fit in a node URI the way
BOLT 8's 33 bytes do.

So the responder sends its key in act two, and the initiator dials with a
32-byte _transport id_, a tagged hash of that key, used as a pre-shared key:

```text
X1X1psk0+mlkem:
  -> psk, r, e
  <- ekem, s
  -> skem, s
  <- skem
```

A node URI is `<transport id>@host:port`. On the wire the acts are:

```text
act 1  ->  version | nonce | ephemeral pk | tag
act 2  <-  version | ct to initiator's ephemeral key | encrypted static pk of responder | tag
act 3  ->  version | encrypted ct to responder's static key | encrypted static pk of initiator | tag
act 4  <-  version | encrypted ct to initiator's static key | tag
```

The id isn't a secret (anyone can hash a key from a `node_announcement`), and
it authenticates nobody. It does two things. A peer that doesn't know the id
fails act one and gets nothing back, so scanning the network doesn't turn up
static keys, as with BOLT 8. And the initiator checks the key in act two
against the id before it sends act three, which carries its own static key
encrypted to the key it just checked. Act four authenticates the responder,
since only the holder of that key could decapsulate act three. The nonce `r`
keeps act one's key fresh per connection.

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
| The Noise ML-KEM draft's names and token rules | It's the Noise project's own, and it has test vectors | [ADR-002](docs/adr/002-noise-draft-x1kmlkem.md) |
| The draft's hybrid layout, with packed P-521 points instead of x-only | Same 66 bytes, keeps the parity of y. Not interoperable with the draft's `P521`, so the suites are named `P521packed` | [ADR-003](docs/adr/003-draft-hybrids-packed-p521.md) |
| `ML-KEM-768+P521packed` is mandatory, and the transport key is not the onion key | Hybrid at every step; each key rotates on its own schedule | [ADR-004](docs/adr/004-mandatory-hybrid-separate-keys.md) |
| `X1X1psk0+mlkem`, with the hash of the transport key as the pre-shared key | A URI carries 32 bytes, scanning finds nothing, and the check is a single hash with no signature in the handshake | [ADR-005](docs/adr/005-connect-by-node-id.md) |

The KEM is a parameter: the handshake takes a small `KEM` interface and never
names a scheme. `FromScheme` adapts any `kem.Scheme` from
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx), and the `hybrid` package
holds the draft's hybrids over [libp521](https://github.com/Roasbeef/libp521).
The KEM's name is part of the protocol name, so each suite derives its own
keys.

## Sizes

Selected rows from `make sizes`, in bytes. `P` is the public key and `C` the
ciphertext; the acts are `1+16+P+16`, `1+C+P+32`, `1+C+P+48` and `1+C+32`.

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| **ML-KEM-768+P521packed** (mandatory) | 1,250 | 1,154 | 1,283 | 2,437 | 2,453 | 1,187 | 7,360 |
| ML-KEM-1024+P521packed | 1,634 | 1,634 | 1,667 | 3,301 | 3,317 | 1,667 | 9,952 |
| ML-KEM-512 | 800 | 768 | 833 | 1,601 | 1,617 | 801 | 4,852 |
| ML-KEM-768 | 1,184 | 1,088 | 1,217 | 2,305 | 2,321 | 1,121 | 6,964 |
| ML-KEM-1024 | 1,568 | 1,568 | 1,601 | 3,169 | 3,185 | 1,601 | 9,556 |
| Kaiburr-1792 | 2,720 | 3,072 | 2,753 | 5,825 | 5,841 | 3,105 | 17,524 |

A handshake happens once per connection, and P-521 adds 396 bytes to
ML-KEM-768's total. Sending the responder's key in act two costs 1,298 bytes
over the `X1Kmlkem` of the first draft (6,062 bytes), which needed the key in
advance.

## Use

```go
params, _ := pqnoise.NewParams(1, pqnoise.FromScheme(kem.MLKEM768))

// The initiator knows only the responder's transport id, from a URI.
id := pqnoise.NewTransportID(respKey.Public())

initiator, _ := pqnoise.NewInitiator(params, initKey, id, rand.Reader)
responder, _ := pqnoise.NewResponder(params, respKey, rand.Reader)

act1, _ := initiator.GenActOne()
_ = responder.RecvActOne(act1) // The initiator knew the id.
act2, _ := responder.GenActTwo()
_ = initiator.RecvActTwo(act2) // The key matches the id.
act3, _ := initiator.GenActThree()
_ = responder.RecvActThree(act3)
act4, _ := responder.GenActFour()
_ = initiator.RecvActFour(act4) // The responder is authenticated.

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
| Go tests | Every scheme completes; altered, truncated, reordered and forged acts are rejected; four of the Noise draft's `X1X1psk0+mlkem` vectors and BOLT 8's message encryption vectors are reproduced; 99.7% statement coverage of the handshake package, and two fuzz targets | No one else has consumed this repository's own vectors |
| [ProVerif](docs/formal/proverif/README.md) | Mutual authentication, secrecy, forward secrecy, initiator identity hiding, and that a responder whose id is unknown never gives out its key, with broken variants that fail | Symbolic: every primitive is ideal |
| [EasyCrypt](docs/formal/easycrypt/README.md) | The initiator's transport keys at acceptance are indistinguishable from random, from the IND-CCA security of the ML-KEM half, two HKDF assumptions and second-preimage resistance of the transport id | Doesn't apply as stated to the mandatory P-521 hybrid, and reaches ML-KEM alone only by an argued instance; one session per side, classical adversary; nothing on authentication, forward secrecy or the responder's keys |
| [Lean](docs/formal/lean/README.md) | Correctness, transcript agreement and rejection of altered acts, over abstract primitives; the model replays the Go vectors byte for byte | No security property |
| [Goose](docs/formal/goose/README.md) | Five Go function bodies meet their specs | The act functions aren't proven yet |
| [VCVio](docs/formal/vcvio/README.md) | Three of the EasyCrypt proof's game steps, restated in Lean | The other five are hypotheses, so the bound isn't a theorem there yet |

None of this is a security proof of the protocol. Post Quantum Noise proves
its patterns in a computational model, and its pqXX has this pattern's tokens without the pre-shared key; nobody has
checked whether that analysis covers the pre-shared key or this framing
([spec](docs/spec/pq-transport.md#choices-this-document-makes)). The KEM code has
had no constant-time audit, and secrets aren't zeroized.

## Open questions

- **Recognizing a node.** Act one's key comes from the transport id and a
  nonce sent in the clear, so a watcher who knows an id can test a recorded
  act one against it. That matters where the address doesn't already say
  which node it is, as behind a shared proxy.
- **Rotating the transport key.** A new key is a new transport id, and URIs
  with the old one stop working. How peers learn the new one is open.
- **Negotiation.** The version byte is unassigned, and how a node that speaks
  both BOLT 8 and this picks between them isn't specified.
- **Denial of service.** A peer that knows the id makes the responder
  encapsulate and send 2,437 bytes before anything is authenticated.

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
