# pq-bolt-noise

The BOLT 8 transport handshake with its three Diffie-Hellman steps replaced
by KEM operations, written against an interface so that the KEM can be
swapped.

This is a research implementation of a draft. No suite or version byte is
assigned, nothing about its security is proven, and it has had no review
beyond what is listed below. Don't run a node on it.

## Why

[BOLT 8](https://github.com/lightning/bolts/blob/master/08-transport.md)
secures the link between two Lightning nodes with
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. Its three acts mix three elliptic
curve Diffie-Hellman results into a chaining key: `es` in act one, `ee` in
act two and `se` in act three. Everything after that is symmetric. The
public keys in the handshake, the node's static key and both ephemeral
keys, are secp256k1 points, and the same curve is what authenticates each
end. An attacker that records a handshake today and later solves the
discrete logarithm problem recovers all three results, and with them the
transport keys, every message on the link and the identity of the
initiator.

A KEM can't stand in for Diffie-Hellman token for token. Only the owner of
a public key can decapsulate, and only the encapsulating side picks the
secret, so each Diffie-Hellman result becomes a ciphertext that travels one
way. [Post Quantum Noise](https://eprint.iacr.org/2022/539) gives the KEM
form of every Noise pattern. The form of XK is X1Kmlkem in the
[Noise ML-KEM draft](https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md),
which this repository follows, and pqXK in the paper. The third result,
`se`, has no direct replacement: the responder can encapsulate to the
initiator's static key only after act three has delivered it. So the pattern has
four messages, and this repository frames them the way BOLT 8 frames XK:

```text
act 1  ->  version | ephemeral pk | ct to responder's static key | tag
act 2  <-  version | ct to initiator's ephemeral key | tag
act 3  ->  version | encrypted static pk of initiator | tag
act 4  <-  version | encrypted ct to initiator's static key | tag
```

This pattern was chosen over the alternative of keeping XK over secp256k1 and
adding one ephemeral KEM exchange (the Noise hybrid forward secrecy
extension). That alternative keeps three acts and changes little on the
wire, but it makes only confidentiality post-quantum and leaves the
authentication of both ends on secp256k1. A hybrid KEM in this pattern gives
the "either half holds" property to confidentiality and authentication
alike. The reasoning is in [ADR-001](docs/adr/001-pqxk-four-acts.md). It
leans on the doubt about secp256k1 in the
[base-layer proposal](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)
that pq-sphinx also follows.

## The fourth act

The initiator is authenticated one message later than in BOLT 8: by its
first transport message, which is its `init`. The responder can send act
four and its own `init` in one flight, so the extra act costs no round trip
before the responder's first message and half a round trip before the
initiator's. The ProVerif model shows that this flight is not forward secret against
an attacker who impersonated the initiator and later learns its static
key, so the spec limits it to what the responder would send to anyone
claiming that key.

Everything symmetric is BOLT 8's, byte for byte, and the transport layer
reproduces BOLT 8's own message encryption vectors. The KEM's name is part
of the protocol name, so each suite derives its own keys.

## The KEM is a parameter

The KEM is a parameter, and this package never names a scheme or branches
on one. The handshake takes its own `KEM` interface: a `kem.Scheme` from
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx), the interface its onion
uses, with a shared secret of any fixed length. `FromScheme` adapts any
`kem.Scheme`, so ML-KEM, Kaiburr and pq-sphinx's hybrids over secp256k1,
secp384k1 and P-521 all work with no change here. The `hybrid` package adds
the Noise ML-KEM draft's own hybrids, `ML-KEM-768+P521packed` and
`ML-KEM-1024+P521packed`: ML-KEM first, then P-521 through
[libp521](https://github.com/Roasbeef/libp521), with keys, ciphertexts and
secrets concatenated. Points use libp521's packed 66 bytes, which keep the
parity of y, where the draft sends x alone, so the names differ from the
draft's ([ADR-003](docs/adr/003-draft-hybrids-packed-p521.md)). One KEM serves
for ephemeral and static keys and must be IND-CCA; for a draft-format hybrid,
whose concatenated secret is not IND-CCA by itself, that requirement falls on
its ML-KEM half, as the spec's security considerations explain.

## Sizes

From `make sizes`, which calls the functions the handshake uses (selected
rows; the command prints 14 schemes besides BOLT 8):

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| ML-KEM-512 | 800 | 768 | 1,585 | 785 | 833 | 801 | 4,004 |
| ML-KEM-768 | 1,184 | 1,088 | 2,289 | 1,105 | 1,217 | 1,121 | 5,732 |
| ML-KEM-1024 | 1,568 | 1,568 | 3,153 | 1,585 | 1,601 | 1,601 | 7,940 |
| Kaiburr-1792 | 2,720 | 3,072 | 5,809 | 3,089 | 2,753 | 3,105 | 14,756 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 2,385 | 1,153 | 1,265 | 1,169 | 5,972 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 2,423 | 1,172 | 1,284 | 1,188 | 6,067 |

The acts are `1+P+C+16`, `1+C+16`, `1+P+32` and `1+C+32` bytes for public
key size `P` and ciphertext size `C`. The spec has every implemented
scheme. A handshake happens once per connection. For ML-KEM-768 the
four acts total 5,732 bytes against BOLT 8's 166.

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

These lines are taken from `Example` in `example_test.go`, which compiles
and runs under `go test` with its output checked. Reading acts off a
connection, timeouts and the `net.Conn` wrapper are left to the caller.

## Formal Verification & Testing

Checked by tests that run in `make check`:

- The handshake for all 14 schemes in `kem.All()`: both ends derive the
  same keys and hashes, the acts have the spec's lengths, and messages
  flow both ways.
- A flipped bit anywhere in an act is rejected: every bit of every act for
  DHKEM-secp256k1, the first and last bit of every field for three schemes,
  and random bits by a property test.
- Wrong static key, wrong version, mismatched protocol name, truncated and
  overlong acts, out-of-order and repeated calls, decapsulation failures,
  forged acts built over a skipped secret, an initiator claiming a key it
  does not hold, the largest message, and key rotation on both ends.
- BOLT 8's message encryption test vectors, through the same code.
- `testdata/vectors.json` for ML-KEM-768 and three hybrids, reproduced by
  `TestVectors`.
- Four of the Noise ML-KEM draft's own X1Kmlkem vectors, two of them
  ML-KEM+P-521 hybrids, reproduced by a second implementation of the
  pattern, which the package must then agree with for every scheme.
- Each input check was removed in turn to confirm that a test fails, with
  one exception listed in [the handoff](docs/next.md).
- Coverage of the package is 99.7% of statements (`go test -cover`).
- Two fuzz targets on the act one and act four readers (`make fuzz`).

Checked in a symbolic model ([ProVerif](docs/formal/proverif/README.md)):
responder and initiator authentication as injective agreement, secrecy and
forward secrecy of transport messages, and identity hiding of the initiator
as an equivalence, with broken variants that fail. That model treats every
primitive as ideal and is not a proof. The results are the ones the handoff
records for 2026-12-07 (ProVerif 2.05, eight variants, 49 seconds). They
were not rerun for this revision of the README.

A [joint ProVerif model](docs/formal/proverif/shared-key/README.md) runs this
handshake and pq-sphinx's onion under one static KEM key and finds no
cross-protocol attack in the symbolic model. It too is symbolic and not a
proof; the computational question is open.

Proven in Lean ([the handshake in Lean](docs/formal/lean/README.md)), as
functional statements over abstract primitives and not as security
properties: correctness given KEM round trips and an AEAD whose decryption
inverts encryption, transcript agreement,
rejection of altered acts unless a named hash collision or AEAD forgery
occurs, and the transport nonce and rekey schedule. The model is also run
against `testdata/vectors.json`: the whole honest handshake, on a KEM that
replays the vectors' recorded KEM outputs, gives the Go acts byte for byte,
and its transport encryption gives the Go messages. Five Go function bodies
are proved against the model or their own specs with Goose and Perennial
([the Goose workspace](docs/formal/goose/README.md)), and the EasyCrypt games
are restated in VCVio with three of their eight steps proved
([the VCVio workspace](docs/formal/vcvio/README.md)).

Proven in EasyCrypt ([the EasyCrypt proof](docs/formal/easycrypt/README.md)),
computationally and for classical adversaries only: with one initiator and
one responder session, the initiator's transport keys at acceptance cannot
be told from random while the responder's static ML-KEM key is secret, under
ML-KEM's IND-CCA security and two assumptions on HKDF. The KEM is modelled as
the draft's hybrid with the responder's Diffie-Hellman key given to the
adversary, so the P-521 half adds nothing to the result, and ML-KEM alone is
argued to be a special case. It says nothing about authentication, forward
secrecy, the responder's keys or more than one session, and its delta form
assumes P-521 key generation never fails, which it does with probability
below 2^-262. It stops at the
initiator's acceptance: the responder may send transport messages with act
four, so the statement is about the keys before anything has been encrypted
under them, and is not a statement about the channel.

Not checked:

- No security proof of this protocol. Post Quantum Noise proves its
  patterns in a computational model, but this spec departs from the
  paper's pseudocode in a few places (listed in the spec), and nobody has
  checked that the proof carries over.
- No independent implementation has consumed this repository's vectors. The
  tests do reproduce two of the Noise ML-KEM draft's vectors, with a second
  implementation that the package is then compared with.
- Nothing about timing. The KEM code is pq-sphinx's, which has had no
  constant-time audit, and secrets are not zeroized.
- No `net.Conn` wrapper, listener, or interoperation with lnd.
- Denial of service: act one costs the responder one decapsulation before
  anything is authenticated, and no cheaper first act is specified.

The open questions (one static key or two, the node URI format, the version
byte, the responder's first flight, and the gaps above) are in
[the open questions page](docs/wiki/open-questions.md) and are tracked as
[GitHub issues](https://github.com/Roasbeef/pq-bolt-noise/issues) in this
repository.

## Documents

- [Index](docs/index.md): the catalog of every document, including the wiki.
- [Specification](docs/spec/pq-transport.md): the draft wire format.
- [Design draft](docs/design.md): the reasoning, with corrections after
  reading the paper.
- [ADR-001](docs/adr/001-pqxk-four-acts.md): why the KEM form of XK in four acts, and not
  XK with the hybrid forward secrecy extension.
- [ADR-002](docs/adr/002-noise-draft-x1kmlkem.md): why act one and the
  protocol name follow the Noise ML-KEM draft.
- [ProVerif model](docs/formal/proverif/README.md): what is and is not
  modelled, and the results.
- [Lean model](docs/formal/lean/README.md) and
  [EasyCrypt proof](docs/formal/easycrypt/README.md): what each proves and
  what it does not.
- [Handoff](docs/next.md): where things stand and what is open.
- [Paper notes](docs/raw/2026-12-07-pq-noise-paper.md): what was read of
  Post Quantum Noise and where.
- [Wiki overview](docs/wiki/overview.md) and
  [open questions](docs/wiki/open-questions.md): the knowledge base built
  from the sources, and what is undecided.
- [Log](docs/log.md): the append-only record of ingests, lint passes and
  changes.

## Siblings

This repository is the transport handshake. The other three replace other
classical pieces of Lightning, each with its own draft:
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx) for onion routing, which
also supplies the KEM interface and implementations used here,
[pq-lightning-gossip](https://github.com/Roasbeef/pq-lightning-gossip) for
gossip, and
[pq-lightning-channels](https://github.com/Roasbeef/pq-lightning-channels)
for the channel state machine.

## Layout

```text
*.go             Package pqnoise: the handshake and transport machine.
cmd/actsize/     Prints the act size table.
testdata/        Test vectors, and rapid regression files.
scripts/         The doc check.
docs/
  spec/          The draft wire format.
  adr/           Decision records.
  formal/        The ProVerif models, the Lean model, the EasyCrypt proof,
                 and the Goose and VCVio workspaces, each with its runner.
  raw/           Sources, or pointers to them.
  wiki/          Concept, implementation and source pages.
  design.md      The design draft.
  next.md        The handoff.
  index.md       Catalog of every document.
  log.md         Append-only record of changes.
```

## Checks

```sh
make check     # gofmt, vet, race tests, coverage, doc and wiki check
make fuzz      # the two fuzz targets
make sizes     # the act size table
make proverif  # the ProVerif model (needs ProVerif 2.05; not part of check)
make proverif-shared-key  # the joint model with the onion (about nine minutes)
make lean      # the Lean model (needs elan; not part of check)
make easycrypt # the EasyCrypt proof (needs EasyCrypt; not part of check)
```

`make check` needs only Go. `make fuzz` ran 30 seconds per target on
2026-12-07 with no failure.

## License

MIT. See [LICENSE](LICENSE).
