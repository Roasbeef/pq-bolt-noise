# Handoff

Date: 2026-12-07. The body of work below is committed on `main` up to
`fe3be1b`. The wiki layer and the expanded README were added in the commits
after it, and all of them are pushed. `git status` and
`git log origin/main..main` are the check; do not assume.

## Where the tree is

The design draft has become a spec, an implementation, vectors, fuzz
targets and a ProVerif model.

| Piece | Where | State |
|---|---|---|
| Wire format | `docs/spec/pq-transport.md` | Draft 0. pqXK in four acts with BOLT 8 framing. |
| Handshake and transport | `params.go`, `machine.go`, `cipher.go`, `transport.go` | Complete for the state machine: four acts, split, framing, rotation. No `net.Conn` wrapper. |
| Randomness hardening | `seec.go` | Optional `SEECReader`; the spec recommends SEEC, local only. |
| Size printer | `cmd/actsize` | `make sizes`. |
| Vectors | `testdata/vectors.json` | ML-KEM-768, DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768. |
| Formal model | `docs/formal/proverif/` | Eight variants, all matching their expected files. |
| Decision | `docs/adr/001-pqxk-four-acts.md` | Accepted for the draft; not ruled on by the owner. |

The dependency on pq-sphinx is the published module at commit
`4c390a45aef8` (`go get github.com/roasbeef/pq-sphinx@main` on 2026-12-07),
with no `replace` directive.

## What was verified, and how

| Claim | How it is known |
|---|---|
| The draft's pattern is pqXK as the paper gives it | Read in Figure 2 of the author's copy of eprint 2022/539, dated May 19, 2022. The eprint PDF itself was behind a Cloudflare challenge and was not read. |
| `make check` passes | Run on 2026-12-07: gofmt, vet, race tests, coverage, doc links; exit 0. |
| Coverage 99.7% of statements | `go test -cover`. The one uncovered branch is a non-ciphertext error from `Decapsulate`, which no implemented scheme returns for a key of its own type. |
| The symmetric layer is BOLT 8's | `TestBolt8TransportVectors` reproduces BOLT 8's message encryption vectors, messages 0, 1, 500, 501, 1000 and 1001. |
| Act sizes | `make sizes`; `TestHandshakeAllSchemes` checks every act against the spec's formulas for all 14 schemes. |
| Vectors reproduce | `TestVectors` regenerates every field from the inputs the file records. These vectors are self-generated: they catch regressions, not a shared misreading of the spec. |
| Each rejecting check has a test that fails without it | A scripted pass removed 33 checks one at a time and ran the tests; every one made a test fail except the one below. |
| Fuzzing | `make fuzz`: `FuzzRecvActOne` and `FuzzRecvActFour`, 30 seconds each on 2026-12-07, no failure. |
| ProVerif results | `make proverif` on 2026-12-07, ProVerif 2.05, 49 seconds; see `docs/formal/proverif/README.md`. |
| Spec and code agree | One read-only review in fresh context compared each act step by step and found no disagreement. |

The one check without its own failing test: in `RecvActFour`, the tag check
on the encrypted ciphertext. With it removed, the ciphertext comes back
nil, and every implemented KEM rejects a nil ciphertext as the wrong
length, which surfaces as the same `ErrAuth`. The check stays, since
going on with no ciphertext is wrong whatever the KEM does.

## Rulings made in this body of work

These are recorded in ADR-001 and the spec's "Choices the source does not
settle". Revisit only with a reason the ADR does not already weigh.

- pqXK, not XK with the hybrid forward secrecy extension.
- Four explicit acts; the responder may send act four and its `init` in one
  flight, and accepts the initiator only after decrypting its first
  transport message.
- `e` in the clear in act one; separate AEAD calls for `s` and the empty
  payload in act three; a tag under `temp_k3` and then the split at the end
  of act four. Each follows Noise and BOLT 8 rather than the paper's
  generated pseudocode, which differs. Act three is 16 bytes longer than
  that pseudocode's third message with an empty payload; act four is the
  same length as its fourth.
- The responder's static key and the prologue are hashed in at the start.
- One KEM for ephemeral and static keys; IND-CCA required.
- The KEM name is part of the protocol name.
- SEEC recommended, not required.

## Owner ruling, 2026-12-07

A node learns a peer's static KEM key from gossip. The existing gossip
network bootstraps the new one, and today's `node_announcement` can carry
the key in a TLV, so this repository needs no mechanism of its own for
that. The one case left is a node that was never announced and is reached
by URI, which is the node URI format item below.

## What is open

- **One static KEM key or two.** Whether the transport static key is also
  the pq-sphinx onion key. The ProVerif model does not share a key between
  the two protocols; doing so is the next modelling step if one key is
  wanted.
- **Node URI format.** XK needs the responder's full public key before act
  one: 1,184 bytes for ML-KEM-768. The design draft lists three options.
- **Mandatory suite and version byte.** The vectors use version 1 as a
  placeholder. Tied to the same decision in pq-sphinx.
- **The responder's first flight.** ProVerif shows that what the responder
  sends with act four is not forward-secret against an impostor who later
  obtains the claimed initiator's static key. The spec limits that flight
  to what it would send to anyone claiming the key. Whether `init` alone is
  acceptable there is for the owner.
- **Protocol name characters.** The KEM names contain `-` and `+`. Whether
  that fits the Noise framework's naming rules was not checked against the
  Noise specification.
- **Dual-stack negotiation** between BOLT 8 and this protocol.
- **Denial of service.** Act one is 2,289 bytes for ML-KEM-768 and costs the
  responder one decapsulation before anything is authenticated.

## What to do next

1. Owner review of ADR-001 and the spec's choices table. Exit: ADR status
   changed to accepted or amended.
2. An independent reading of the spec into a second implementation that
   consumes `testdata/vectors.json`. Exit: it reproduces every field.
3. Model the shared static key with pq-sphinx's onion. Exit: a ProVerif
   variant with one key used by both protocols, with its results recorded.
4. A `net.Conn` wrapper in the style of brontide's, if the package is to be
   tried inside lnd.
