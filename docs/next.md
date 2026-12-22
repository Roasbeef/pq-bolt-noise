# Handoff

Date: 2026-12-22. The baseline is `main` after the pull request that ported
the EasyCrypt and VCVio work, on top of `90a8145` (the merge of #28, which
implemented ADR-005). The handshake
is the Noise ML-KEM draft's `X1X1psk0+mlkem`, with the hash of the
responder's transport key as the pre-shared key and the node URI's id
(ADR-005). The hybrids are the draft's over packed P-521 (ADR-003).
`ML-KEM-768+P521packed` is mandatory, and the transport key is separate
from the onion key (ADR-004). It depends on pq-sphinx `4c390a45aef8` and
libp521 `88cba29`. `git log origin/main..` and `git status` are the check;
do not assume.

## Where the tree is

| Piece | Where | State |
|---|---|---|
| Wire format | `docs/spec/pq-transport.md` | Draft 1. `X1X1psk0+mlkem` in four acts with BOLT 8 framing, and the transport id. |
| Handshake and transport | `params.go`, `machine.go`, `id.go`, `cipher.go`, `transport.go` | Complete for the state machine: four acts, split, framing, rotation. `NewInitiator` takes a `TransportID`, `NewResponder` none. No `net.Conn` wrapper. |
| Randomness hardening | `seec.go` | Optional `SEECReader`; the spec recommends SEEC, local only. |
| Size printer | `cmd/actsize` | `make sizes`. |
| Vectors | `testdata/vectors.json` | ML-KEM-768, DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768, ML-KEM-768+P521packed, with the transport id and act one's nonce. |
| Draft vectors | `testdata/noise-mlkem-draft.json` | Four of the draft's `X1X1psk0+mlkem` vectors. |
| Draft hybrids | `hybrid/`, `kem.go` | The Noise draft's ML-KEM+P-521 construction with packed points. |
| ProVerif | `docs/formal/proverif/` | Rewritten for the new pattern: fifteen variants, all matching. The act-two query was fixed after review to compare act one's hash on both sides, and `reach-implicit` guards that fix. |
| Joint symbolic model | `docs/formal/proverif/shared-key/` | Still of `X1Kmlkem`, on purpose, on pinned copies of the old libraries. Ten variants, all matching. |
| Lean model | `docs/formal/lean/` | Ported: correctness, transcript agreement, rejection of altered acts and of a key that does not match the id, and the vector replay. |
| Goose workspace | `docs/formal/goose/` | Ported: the translation is regenerated, and the five body proofs and the axiom audit pass. |
| EasyCrypt proof | `docs/formal/easycrypt/` | Ported, no admit: initiator key secrecy for one session per side, under IND-CCA of the ML-KEM half, the Dual and Mu HKDF assumptions, and second-preimage resistance of the transport id. Doesn't apply as stated to the mandatory hybrid, and reaches ML-KEM alone only by an argued instance. Needs Alt-Ergo and Z3. |
| VCVio workspace | `docs/formal/vcvio/` | Ported: three game steps proved, five stated as hypotheses, no sorry. |
| Decisions | `docs/adr/` | ADR-001 to ADR-005, with ADR-005 implemented. |

## What was verified, and how

| Claim | How it is known |
|---|---|
| The handshake is the draft's `X1X1psk0+mlkem` | `draft_test.go`, 2026-12-21: a second implementation of the draft's token rules reproduces four of its vectors byte for byte and agrees with the package for every scheme. |
| `make check` passes | Run on 2026-12-21 on this tree: gofmt, vet, race tests, coverage (99.7% of the handshake package, 93.9% of `hybrid`), doc check; exit 0. |
| The id check matters | `TestImpostorOwnKey` fails with the check in `recvActTwo` removed. `TestImpostorVictimKey` and `TestRemoteStaticGate` fail if the initiator treats the responder as authenticated after act two. Checked by hand on 2026-12-21. |
| The act-two parse check has a test | `TestBadKeyWithValidTag` gives the initiator the id of a key that does not parse, and fails with the check removed. |
| Vectors reproduce | `TestVectors`. These vectors are self-generated: they catch regressions, not a shared misreading of the spec. |
| Act sizes | `make sizes`; `TestHandshakeAllSchemes` checks every act against the spec's formulas. |
| ProVerif results | `make proverif` on 2026-12-21, ProVerif 2.05, 439.5 s with other jobs running, all fourteen variants matched; `reach-implicit`, added on 2026-12-22, matches in about 6 s. Its README says what each shows and which three variants did not finish. |
| Joint ProVerif results | `make proverif-shared-key` on 2026-12-21, 1,076.74 s with other jobs running, all ten matched, on the `X1Kmlkem` libraries. |
| Lean theorems | `make lean` on 2026-12-21, exit 0. Over abstract primitives; no security property. |
| Goose proofs | `make goose PERENNIAL=../perennial-goose` on 2026-12-21, exit 0. |
| EasyCrypt proof | `make easycrypt` on 2026-12-22, all five files ok, 38.7 s wall. Removing the transport id check in `HS.i2` makes `Secrecy.ec` fail at line 846, checked by hand; the README lists four more mutations, run once by the porter. |
| VCVio theorems | `make vcvio` on 2026-12-22, exit 0; the axiom audit shows only `propext`, `Classical.choice` and `Quot.sound`. |
| The passive watcher's cost | Measured, not in the repository: testing one recorded act one against one transport id took about 3.3 µs on one core of the development machine. |

The 33-check mutation pass of the first draft was not redone for the new
acts; the Go mutations above were run by hand. The last full `make
proverif` ran on a machine loaded by other jobs: eleven variants matched,
and the other three hit the ten-minute limit and matched when rerun alone
(394 to 423 s each).

## Rulings

They are in ADR-001 to ADR-005 and the spec's "Choices this document
makes". Revisit one only with a reason its record does not already weigh.
The newest: a node is reached as `<transport id>@host:port`, where the
transport id is the tagged hash of its transport static key; the identity
key hash with a signature in act two was considered and not taken (owner,
2026-12-21, ADR-005).

## What is open

The [open questions page](wiki/open-questions.md) has each item in full.

- Owner decisions: the version byte (#3), the rest of ADR-001's choices
  (#5), how long a transport key lives and how peers holding an old id learn
  the new one, and whether the passive watcher (a recorded act one can be
  tested against every known id) needs anything.
- Gaps in the evidence: whether Post Quantum Noise's pqXX analysis covers a
  public pre-shared key (#6), no independent implementation (#7), timing
  and zeroization (#9), and the unfinished Goose and VCVio proofs (#23,
  #24, filed against the old pattern).
- Not designed: a `net.Conn` wrapper (#8), dual-stack negotiation (#11), and
  any cookie against a peer that knows the id (#12).
- In pq-lightning-gossip, how an unannounced node's node id is bound to its
  transport key, now that the handshake carries no identity record.

## What to do next

1. Owner review of the rest of ADR-001 and the spec's choices table (#5).
2. An independent implementation that consumes `testdata/vectors.json`.
   Exit: it reproduces every field.
3. Reserve the mandatory suite's version byte and regenerate the vectors on
   purpose. Exit: the spec names it and `make check` passes.
4. A `net.Conn` wrapper in the style of brontide's, if the package is to be
   tried inside lnd.
5. Extend the Goose proofs from the helpers to the acts, starting with the
   id check in `recvActTwo`.

The formal gates, none part of `make check`: `make proverif` (ProVerif
2.05, several minutes), `make proverif-shared-key` (about ten to eighteen
minutes), `make lean`, `make easycrypt`, `make goose
PERENNIAL=<checkout at 4b18a8f>`, and `make vcvio`.
