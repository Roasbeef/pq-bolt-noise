# Handoff

Date: 2026-12-21. The baseline is `main` at `a32cce5`, the merge of pull
request #25, plus the documentation pass that rewrote this page. The
handshake is the Noise ML-KEM draft's X1Kmlkem (ADR-002), with the draft's
hybrids over packed P-521 (ADR-003). `ML-KEM-768+P521packed` is mandatory,
and the transport key is separate from the onion key (ADR-004). It depends
on pq-sphinx `4c390a45aef8` and libp521 `88cba29`. `git log origin/main..`
and `git status` are the check; do not assume.

## Where the tree is

The design draft has become a spec, an implementation, vectors, fuzz
targets and a ProVerif model.

| Piece | Where | State |
|---|---|---|
| Wire format | `docs/spec/pq-transport.md` | Draft 0. X1Kmlkem in four acts with BOLT 8 framing. |
| Handshake and transport | `params.go`, `machine.go`, `cipher.go`, `transport.go` | Complete for the state machine: four acts, split, framing, rotation. No `net.Conn` wrapper. |
| Randomness hardening | `seec.go` | Optional `SEECReader`; the spec recommends SEEC, local only. |
| Size printer | `cmd/actsize` | `make sizes`. |
| Vectors | `testdata/vectors.json` | ML-KEM-768, DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768, ML-KEM-768+P521packed. |
| Draft hybrids | `hybrid/`, `kem.go` | The Noise draft's ML-KEM+P-521 construction with packed points, behind the package's own `KEM` interface. |
| Formal model | `docs/formal/proverif/` | Eight variants, all matching their expected files. |
| Joint symbolic model | `docs/formal/proverif/shared-key/` | One static KEM key used by this handshake and pq-sphinx's onion. Ten variants; `make proverif-shared-key`. |
| Lean model | `docs/formal/lean/` | The handshake with stage-indexed state; functional theorems and a check against the vectors. `make lean`. |
| EasyCrypt proof | `docs/formal/easycrypt/` | Initiator key secrecy, computational, classical, one session each side. `make easycrypt`. |
| Goose workspace | `docs/formal/goose/` | The package translated by Goose at Perennial `4b18a8f`, Lean 4.34.1; body proofs of `nonceBytes`, `advance` (given `rotateKey`'s contract), `checkAct`, `expect`, `finish`, with an axiom audit. `make goose PERENNIAL=<checkout>`. |
| VCVio workspace | `docs/formal/vcvio/` | The EasyCrypt games restated with VCVio `a67dc14`, Lean 4.36.0; `hop_final`, `hopA` and `hop_sched` proved, the other five steps stated, the theorem assembled from them as hypotheses. `make vcvio`. |
| Decision | `docs/adr/001-pqxk-four-acts.md` | Accepted for the draft and amended by ADR-002 and ADR-003; the remaining choices are not ruled on. |
| Decision | `docs/adr/002-noise-draft-x1kmlkem.md` | Accepted by the owner, 2026-12-21. |
| Decision | `docs/adr/003-draft-hybrids-packed-p521.md` | Accepted by the owner, 2026-12-21. |
| Decision | `docs/adr/004-mandatory-hybrid-separate-keys.md` | Accepted by the owner, 2026-12-21. |



## What was verified, and how

| Claim | How it is known |
|---|---|
| The handshake is the Noise ML-KEM draft's X1Kmlkem | `draft_test.go`, 2026-12-21: a second implementation reproduces four of the draft's vectors and agrees with the package for all 16 schemes. The two ML-KEM+P-521 vectors run through the `hybrid` package with a test-only x-only P-521, which checks the layout of the halves; the packed parity bit itself is the repository's own. |
| The draft hybrids | `hybrid/hybrid_test.go` and `kem_test.go`, 2026-12-21: layout, names, parity, every rejection with a test, 93.9% of the package's statements. `make check` and `make fuzz` exit 0. |
| The design draft's pattern is pqXK as the paper gives it | Read in Figure 2 of the author's copy of eprint 2022/539, dated May 19, 2022. The eprint PDF itself was behind a Cloudflare challenge and was not read. |
| `make check` passes | Run on 2026-12-21 on the documentation pass: gofmt, vet, race tests, coverage, doc check; exit 0. |
| Coverage 99.7% of statements | `go test -cover`, rerun on 2026-12-21 with the same figure. The one uncovered branch is a non-ciphertext error from `Decapsulate`, which no implemented scheme returns for a key of its own type. |
| The symmetric layer is BOLT 8's | `TestBolt8TransportVectors` reproduces BOLT 8's message encryption vectors, messages 0, 1, 500, 501, 1000 and 1001. |
| Act sizes | `make sizes`; `TestHandshakeAllSchemes` checks every act against the spec's formulas for all 16 schemes. |
| Vectors reproduce | `TestVectors` regenerates every field from the inputs the file records. These vectors are self-generated: they catch regressions, not a shared misreading of the spec. |
| Each rejecting check has a test that fails without it | A scripted pass removed 33 checks one at a time and ran the tests; every one made a test fail except the one below. |
| Fuzzing | `make fuzz`: `FuzzRecvActOne` and `FuzzRecvActFour`, 30 seconds each on 2026-12-21, no failure. |
| ProVerif results | `make proverif` on 2026-12-21, ProVerif 2.05, 40 seconds, all eight variants matched; see `docs/formal/proverif/README.md`. |
| Joint ProVerif results with one static key | `make proverif-shared-key` on 2026-12-21, ProVerif 2.05, 591 seconds, all ten variants matched. Symbolic only; see `docs/formal/proverif/shared-key/README.md`. |
| Lean theorems | `make lean` on 2026-12-08 at the merge, exit 0; rerun 2026-12-21 on `lean-goose-vcv`, exit 0. Correctness (conditional on KEM round trips), transcript agreement, rejection of altered acts (conditional on named collision and forgery events), and the nonce and rekey schedule, over abstract primitives. Hash chain, split and transport checked against `testdata/vectors.json`, and since 2026-12-21 the whole honest run: all eight act functions on a KEM that replays the vectors' recorded KEM outputs give the four Go acts byte for byte (the KEM's own answers are checked on the Go side). No security property. See `docs/formal/lean/README.md`. |
| EasyCrypt lemma | `make easycrypt` on 2026-12-21, exit 0. `initiator_key_secrecy_delta`: with one initiator and one responder session, against a classical adversary holding the initiator's static and ephemeral keys and the responder's DH key, everything but the ML-KEM half of the responder's static key, the initiator's transport keys at acceptance cannot be told from random, up to the KEM's IND-CCA advantage, two HKDF assumptions and twice the KEM's failure probability. Does not apply as stated to the mandatory suite (below). Nothing on authentication, forward secrecy or the responder's keys. See `docs/formal/easycrypt/README.md`. |
| Goose proofs | `make goose PERENNIAL=../perennial-goose` on 2026-12-21 on the merged branch, exit 0, 30.2 s with Perennial built. The translation is regenerated and compared byte for byte; the audit rejects any axiom beyond Lean's three. Trusted: the Go semantics, the translator, the bodies of `crypto/cipher`, `chacha20poly1305`, `hkdf` and `kem`, `rotateKey`'s contract, and the package globals' initial values. See `docs/formal/goose/README.md`. |
| VCVio proofs | `make vcvio` on 2026-12-21 on the merged branch, exit 0. Three game steps proved; `hop_kem`, `hopB` to `hopE` stated, not proved, so the secrecy bound is not a theorem of this workspace. See `docs/formal/vcvio/README.md`. |
| Spec and code agree | One read-only review in fresh context compared each act step by step and found no disagreement. |

The one check without its own failing test: in `RecvActFour`, the tag check
on the encrypted ciphertext. With it removed, the ciphertext comes back
nil, and every implemented KEM rejects a nil ciphertext as the wrong
length, which surfaces as the same `ErrAuth`. The check stays, since
going on with no ciphertext is wrong whatever the KEM does.

## Rulings

They are in ADR-001 to ADR-005 and the spec's "Choices the source does not
settle". Revisit one only with a reason its record does not already weigh.
One is in no ADR: a node learns a peer's static KEM key from gossip, which
today's `node_announcement` can bootstrap with a TLV (owner, 2026-12-07).
ADR-005 will make that unnecessary for connecting: the responder sends its key
to a peer that knows its node id.

## What is open

The [open questions page](wiki/open-questions.md) has each item in full.

- Owner decisions: which hash a node id is (#2, ADR-005), the version byte (#3) and the
  rest of ADR-001's choices (#5). Whether `init` may ride with act four (#4)
  is settled: it may, and nothing else may, which BOLT 1 already requires.
- Gaps in the evidence: whether Post Quantum Noise's proof carries over
  (#6), no independent implementation (#7), timing and zeroization (#9), and
  the unfinished Goose and VCVio proofs (#23, #24).
- Not designed: a `net.Conn` wrapper (#8), dual-stack negotiation (#11), and
  any cheaper act one against denial of service (#12).
- **The EasyCrypt result does not reach the mandatory suite.**
  `initiator_key_secrecy_delta` covers ML-KEM alone, through a trivial
  Diffie-Hellman half (argued, not checked), with ML-KEM's failure
  probability as an input. Its hypothesis `dkg_ll` needs Diffie-Hellman key
  generation always to return, and P-521 rejects a seed with probability
  below 2^-262.

## What to do next

0. Implement ADR-005: `X1X1mlkem` with `psk0`. Settle which hash the node id is
   and what act two carries, then change the spec, the acts and the vectors
   together, and redo the ProVerif model first, with an attacker that knows
   the node id. Exit: the model covers both authentications and both sides'
   identity hiding, with a variant that skips the check before act three and
   fails, and `make check` passes. Do this before items 2, 3, 5 and 6, which
   would otherwise be done for a pattern that is being replaced.
1. Owner review of the rest of ADR-001 and the spec's choices table (#5). Exit: ADR status
   changed to accepted or amended.
2. An independent reading of the spec into a second implementation that
   consumes `testdata/vectors.json`. Exit: it reproduces every field.
3. Reserve the mandatory suite's version byte and regenerate the vectors
   on purpose. Exit: the spec names it and `make check` passes.
4. A `net.Conn` wrapper in the style of brontide's, if the package is to be
   tried inside lnd.
5. Extend the Goose proofs from the helpers to the acts: `rotateKey` against
   HKDF's contract, the symmetric state, then `GenActOne` through
   `RecvActFour` against the act functions the vector check runs. Exit: each
   act's spec in `docs/formal/goose/Audit.lean`, `make goose` passing.
   In VCVio, prove `hop_kem` and `hopB` to `hopE`, so the secrecy bound
   stands without hypotheses. Exit: `initiator_key_secrecy` with no Hop
   hypothesis in `docs/formal/vcvio/PqNoiseVCV/Axioms.lean`.
6. Make the EasyCrypt result apply to the mandatory suite, by removing
   `dkg_ll` or charging for a rejected seed. Then extend it towards
   authentication, and towards a channel-security statement that includes
   the responder's first flight. Exit: lemmas checked by
   `make easycrypt` with their limits stated in its README.

The formal gates, none part of `make check`: `make proverif` (ProVerif 2.05,
under a minute), `make proverif-shared-key` (ProVerif 2.05, about nine
minutes), `make lean` (Lean `v4.36.0` through elan, seconds),
`make easycrypt` (EasyCrypt with Alt-Ergo, seconds), `make goose
PERENNIAL=<checkout at 4b18a8f>` (about 30 seconds once Perennial is built),
and `make vcvio` (VCVio's packages must be present; about 31 seconds once
they are built).
