# pq-bolt-noise

The BOLT 8 transport handshake with its three Diffie-Hellman steps replaced
by KEM operations, written against an interface so that the KEM can be
swapped.

This is a research implementation of a draft. No suite or version byte is
assigned, nothing about its security is proven, and it has had no review
beyond what is listed below. Don't run a node on it.

## What it is

BOLT 8 is `Noise_XK_secp256k1_ChaChaPoly_SHA256`: three acts, three
elliptic curve Diffie-Hellman results mixed into the keys. An attacker that
records a handshake and later solves the discrete logarithm problem reads
the link.

A KEM can't stand in for Diffie-Hellman token for token, because only the
key's owner can decapsulate. Post Quantum Noise
([eprint 2022/539](https://eprint.iacr.org/2022/539)) gives the KEM form of
XK, pqXK, and this repository frames it the way BOLT 8 frames XK:

```text
act 1  ->  version | ct to responder's static key | ephemeral pk | tag
act 2  <-  version | ct to initiator's ephemeral key | tag
act 3  ->  version | encrypted static pk of initiator | tag
act 4  <-  version | encrypted ct to initiator's static key | tag
```

The fourth act is new. The responder can only encapsulate to the
initiator's static key after act three has delivered it, so the initiator
is authenticated one message later than in BOLT 8: by its first transport
message, which is its `init`. The responder can send act four and its own
`init` in one flight. Everything symmetric is BOLT 8's, byte for byte, and
the transport layer reproduces BOLT 8's own message encryption vectors.

The KEM is a `kem.Scheme` from
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx), the same interface its
onion uses, so ML-KEM, Kaiburr and the classical-plus-lattice hybrids over
secp256k1, secp384k1 and P-521 all work with no change here.

## Sizes

From `make sizes`, which calls the functions the handshake uses (selected
rows):

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| ML-KEM-512 | 800 | 768 | 1,585 | 785 | 833 | 801 | 4,004 |
| ML-KEM-768 | 1,184 | 1,088 | 2,289 | 1,105 | 1,217 | 1,121 | 5,732 |
| ML-KEM-1024 | 1,568 | 1,568 | 3,153 | 1,585 | 1,601 | 1,601 | 7,940 |
| Kaiburr-1792 | 2,720 | 3,072 | 5,809 | 3,089 | 2,753 | 3,105 | 14,756 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 2,385 | 1,153 | 1,265 | 1,169 | 5,972 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 2,423 | 1,172 | 1,284 | 1,188 | 6,067 |

The acts are `1+C+P+16`, `1+C+16`, `1+P+32` and `1+C+32` bytes for public
key size `P` and ciphertext size `C`. The spec has every implemented
scheme. A handshake happens once per connection.

## Use

```go
params, _ := pqnoise.NewParams(1, kem.MLKEM768)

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

## What's been checked, and what hasn't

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
- `testdata/vectors.json` for ML-KEM-768 and two hybrids, reproduced by
  `TestVectors`.
- Each input check was removed in turn to confirm that a test fails, with
  one exception listed in [the handoff](docs/next.md).
- Coverage of the package is 99.7% of statements (`go test -cover`).
- Two fuzz targets on the act one and act four readers (`make fuzz`).

Checked in a symbolic model ([ProVerif](docs/formal/proverif/README.md)):
responder and initiator authentication as injective agreement, secrecy and
forward secrecy of transport messages, and identity hiding of the initiator
as an equivalence, with broken variants that fail. That model treats every
primitive as ideal and is not a proof.

Not checked:

- No security proof of this protocol. Post Quantum Noise proves its
  patterns in a computational model, but this spec departs from the
  paper's pseudocode in a few places (listed in the spec), and nobody has
  checked that the proof carries over.
- No independent implementation has consumed the vectors.
- Nothing about timing. The KEM code is pq-sphinx's, which has had no
  constant-time audit, and secrets are not zeroized.
- No `net.Conn` wrapper, listener, or interoperation with lnd.

## Documents

- [Index](docs/index.md): the catalog of every document, including the wiki.
- [Specification](docs/spec/pq-transport.md): the draft wire format.
- [Design draft](docs/design.md): the reasoning, with corrections after
  reading the paper.
- [ADR-001](docs/adr/001-pqxk-four-acts.md): why pqXK in four acts, and not
  XK with the hybrid forward secrecy extension.
- [ProVerif model](docs/formal/proverif/README.md): what is and is not
  modelled, and the results.
- [Handoff](docs/next.md): where things stand and what is open.
- [Paper notes](docs/raw/2026-12-07-pq-noise-paper.md): what was read of
  Post Quantum Noise and where.

Related: [pq-sphinx](https://github.com/Roasbeef/pq-sphinx) for the onion
and the KEM implementations, pq-lightning-channels for the channel type.

## Checks

```sh
make check     # gofmt, vet, race tests, coverage, doc and wiki check
make fuzz      # the two fuzz targets
make sizes     # the act size table
make proverif  # the ProVerif model (needs ProVerif 2.05)
```

## License

MIT. See [LICENSE](LICENSE).
