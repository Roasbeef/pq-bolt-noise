# Handoff

Update, 2026-12-21: act one is now `e, skem` and the protocol name
`Noise_X1Kmlkem_<kem>_ChaChaPoly_SHA256`, following the Noise ML-KEM draft
([ADR-002](adr/002-noise-draft-x1kmlkem.md), merged in pull request #20).
On the branch `draft-hybrid`, the transport also has the draft's hybrids,
`ML-KEM-768+P521packed` and `ML-KEM-1024+P521packed`: ML-KEM first, P-521
points in libp521's 66-byte packed form, both secrets concatenated into
MixKey ([ADR-003](adr/003-draft-hybrids-packed-p521.md)). The handshake now
takes its own `KEM` interface, with `FromScheme` for pq-sphinx's schemes,
and depends on libp521 at `88cba29`. The EasyCrypt proof was reworked so its
secrecy rests on the ML-KEM half. That branch merged as pull request #21.
On the branch `lean-goose-vcv`, the Lean model now runs the whole honest
handshake against the vectors on a KEM that replays their recorded KEM
outputs; `docs/formal/goose/` translates the package with Goose and proves
five Go function bodies (`nonceBytes`, `advance`, `checkAct`, `expect`,
`finish`) with Perennial, two of them against the model; and
`docs/formal/vcvio/` restates the EasyCrypt games in VCVio and proves three
of their eight steps. The dates below are those of the earlier runs unless a
row says otherwise.

Date: 2026-12-07, with updates on 2026-12-08 and 2026-12-09. Everything
below is committed and pushed on `main`, which was at `701be30` (the merge
of pull request #18) when the 2026-12-09 lint pass started. That merge
brought in the branch `fv2-round`, which had joined three formal
verification branches (`fv2-stages`, `fv2-comp`, `fv2-sharedkey`). The
lint pass is on the branch `docs-pass`, cut from `701be30`; it changes
documents only. `git log origin/main..` and `git status` are the check; do
not assume.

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
| Decision | `docs/adr/001-pqxk-four-acts.md` | Accepted for the draft; not ruled on by the owner. |
| Decision | `docs/adr/002-noise-draft-x1kmlkem.md` | Accepted by the owner, 2026-12-21. |
| Decision | `docs/adr/003-draft-hybrids-packed-p521.md` | Accepted by the owner, 2026-12-21. |

The dependency on pq-sphinx is the published module at commit
`4c390a45aef8` (`go get github.com/roasbeef/pq-sphinx@main` on 2026-12-07),
with no `replace` directive.

## What was verified, and how

| Claim | How it is known |
|---|---|
| The handshake is the Noise ML-KEM draft's X1Kmlkem | `draft_test.go`, 2026-12-21: a second implementation reproduces four of the draft's vectors and agrees with the package for all 16 schemes. The two ML-KEM+P-521 vectors run through the `hybrid` package with a test-only x-only P-521, which checks the layout of the halves; the packed parity bit itself is the repository's own. |
| The draft hybrids | `hybrid/hybrid_test.go` and `kem_test.go`, 2026-12-21: layout, names, parity, every rejection with a test, 93.9% of the package's statements. `make check` and `make fuzz` exit 0. |
| The design draft's pattern is pqXK as the paper gives it | Read in Figure 2 of the author's copy of eprint 2022/539, dated May 19, 2022. The eprint PDF itself was behind a Cloudflare challenge and was not read. |
| `make check` passes | Run on 2026-12-09 on the `docs-pass` branch: gofmt, vet, race tests, coverage, doc check; exit 0. Also run on 2026-12-07 and at the 2026-12-08 merge. |
| Coverage 99.7% of statements | `go test -cover`, rerun on 2026-12-09 with the same figure. The one uncovered branch is a non-ciphertext error from `Decapsulate`, which no implemented scheme returns for a key of its own type. |
| The symmetric layer is BOLT 8's | `TestBolt8TransportVectors` reproduces BOLT 8's message encryption vectors, messages 0, 1, 500, 501, 1000 and 1001. |
| Act sizes | `make sizes`; `TestHandshakeAllSchemes` checks every act against the spec's formulas for all 14 schemes. |
| Vectors reproduce | `TestVectors` regenerates every field from the inputs the file records. These vectors are self-generated: they catch regressions, not a shared misreading of the spec. |
| Each rejecting check has a test that fails without it | A scripted pass removed 33 checks one at a time and ran the tests; every one made a test fail except the one below. |
| Fuzzing | `make fuzz`: `FuzzRecvActOne` and `FuzzRecvActFour`, 30 seconds each on 2026-12-07, no failure. |
| ProVerif results | `make proverif` on 2026-12-07, ProVerif 2.05, 49 seconds; see `docs/formal/proverif/README.md`. |
| Joint ProVerif results with one static key | `make proverif-shared-key` on 2026-12-08, ProVerif 2.05, 554 seconds, every variant matched, as its README records. Not rerun at the merge. Symbolic only; see `docs/formal/proverif/shared-key/README.md`. |
| Lean theorems | `make lean` on 2026-12-08 at the merge, exit 0; rerun 2026-12-21 on `lean-goose-vcv`, exit 0. Correctness (conditional on KEM round trips), transcript agreement, rejection of altered acts (conditional on named collision and forgery events), and the nonce and rekey schedule, over abstract primitives. Hash chain, split and transport checked against `testdata/vectors.json`, and since 2026-12-21 the whole honest run: all eight act functions on a KEM that replays the vectors' recorded KEM outputs give the four Go acts byte for byte (the KEM's own answers are checked on the Go side). No security property. See `docs/formal/lean/README.md`. |
| EasyCrypt lemma | `make easycrypt` on 2026-12-08 at the merge, exit 0. `initiator_key_secrecy_delta`: with one initiator and one responder session, against a classical adversary holding every secret key except the responder's static key, the initiator's transport keys at acceptance cannot be told from random, up to the KEM's IND-CCA advantage, two HKDF assumptions and twice the KEM's failure probability. Nothing on authentication, forward secrecy or the responder's keys. See `docs/formal/easycrypt/README.md`. |
| Goose proofs | `make goose PERENNIAL=../perennial-goose` on 2026-12-21 on the merged branch, exit 0, 30.2 s with Perennial built. The translation is regenerated and compared byte for byte; the audit rejects any axiom beyond Lean's three. Trusted: the Go semantics, the translator, the bodies of `crypto/cipher`, `chacha20poly1305`, `hkdf` and `kem`, `rotateKey`'s contract, and the package globals' initial values. See `docs/formal/goose/README.md`. |
| VCVio proofs | `make vcvio` on 2026-12-21 on the merged branch, exit 0. Three game steps proved; `hop_kem`, `hopB` to `hopE` stated, not proved, so the secrecy bound is not a theorem of this workspace. See `docs/formal/vcvio/README.md`. |
| Spec and code agree | One read-only review in fresh context compared each act step by step and found no disagreement. |

The one check without its own failing test: in `RecvActFour`, the tag check
on the encrypted ciphertext. With it removed, the ciphertext comes back
nil, and every implemented KEM rejects a nil ciphertext as the wrong
length, which surfaces as the same `ErrAuth`. The check stays, since
going on with no ciphertext is wrong whatever the KEM does.

## Rulings made in this body of work

These are recorded in ADR-001 and the spec's "Choices the source does not
settle". Revisit only with a reason the ADR does not already weigh.

- The KEM form of XK (X1Kmlkem since ADR-002), not XK with the hybrid forward secrecy extension.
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

- **One static KEM key or two** ([#1](https://github.com/Roasbeef/pq-bolt-noise/issues/1)).
  Whether the transport static key is also the pq-sphinx onion key. The
  choice is the owner's. The joint symbolic model in
  `docs/formal/proverif/shared-key/` now gives this much. With one key used
  by both protocols, ProVerif finds no attack: every handshake and onion
  result is the one each protocol's own model gives. Removing the key
  separation alone also gives no attack. Removing it and publishing the
  onion's replay tag breaks responder authentication and the secrecy of the
  initiator's message, and the same leak with the separation kept is
  harmless, so the model can see a cross-protocol attack and the separation
  is what stops this one. That separation comes from the HMAC key (the
  onion's labels against HKDF's salt), which was read from the code and is
  not checked by the model. Forward secrecy was checked without the onion's
  three-hop routes, which did not terminate. The computational claim, joint
  security under one IND-CCA key with both decapsulation oracles at once, is
  unproven.
- **Node URI format.** XK needs the responder's full public key before act
  one: 1,184 bytes for ML-KEM-768. The design draft lists three options.
- **Mandatory suite and version byte** ([#3](https://github.com/Roasbeef/pq-bolt-noise/issues/3)).
  The vectors use version 1 as a placeholder. Tied to the same decision in
  pq-sphinx. Found independently by the Lean and EasyCrypt work: the
  version byte is compared but never hashed into the transcript (Lean's
  `transcript_version` proves a changed version byte leaves the transcript
  unchanged; row 8 of the EasyCrypt README's departures table). With one
  suite this is harmless, since a changed byte only aborts. Once a node
  speaks more than one version, two versions that shared a protocol name
  could not be told apart by the transcript hash.
- **Key indistinguishability stops at the initiator's acceptance**
  ([#4](https://github.com/Roasbeef/pq-bolt-noise/issues/4), [#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6)).
  The spec lets the responder send transport messages in the same flight as
  act four, so one transport key may have encrypted data before the
  initiator accepts. The EasyCrypt lemma is about the keys at acceptance in
  a run where nothing has been encrypted under them, and it leaves the
  responder's split and its first flight out. A full proof has to be a
  channel-security statement. The spec's security considerations now state
  this as a limit of the analysis; no normative rule changed.
- **What the EasyCrypt result does not reach** ([#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6)).
  It uses neither the AEAD nor the ephemeral KEM: the hash and the AEAD are
  abstract and nothing is assumed of them, and the adversary holds the
  ephemeral private key. Of the suites, `initiator_key_secrecy_delta`
  covers ML-KEM alone, with ML-KEM's failure probability as an input; that
  ML-KEM's encapsulation always returns is by its specification, and the Go
  wrapper was not checked for it. It
  does not cover the hybrid with the Go DHKEM, whose encapsulation can
  reject a seed, against the hypothesis `enc_ok_ll`. It assumes HKDF keyed
  through its input keying material at a public salt (`Ext`, a dual-PRF
  style assumption on HMAC-SHA256), besides HKDF as a multi-key PRF under
  its salt. Authentication, forward secrecy, the responder's keys, more
  than one session and quantum adversaries are all outside it.
- **The responder's first flight.** ProVerif shows that what the responder
  sends with act four is not forward-secret against an impostor who later
  obtains the claimed initiator's static key. The spec limits that flight
  to what it would send to anyone claiming the key. Whether `init` alone is
  acceptable there is for the owner.
- **The mandatory suite.** The draft-format hybrid, ML-KEM alone, or
  something else; and whether pq-sphinx's curve-first hybrids stay usable
  over the transport. See [open questions](wiki/open-questions.md).
- **The P-521 half of a hybrid is not in any proof.** The EasyCrypt result
  holds with the responder's DH key given away; secrecy from P-521 alone
  would need a Diffie-Hellman assumption.
- **Dual-stack negotiation** between BOLT 8 and this protocol.
- **Denial of service.** Act one is 2,289 bytes for ML-KEM-768 and costs the
  responder one decapsulation before anything is authenticated.

## What to do next

1. Owner review of ADR-001 and the spec's choices table. Exit: ADR status
   changed to accepted or amended.
2. An independent reading of the spec into a second implementation that
   consumes `testdata/vectors.json`. Exit: it reproduces every field.
3. Owner ruling on one static key or two, with the joint model's results
   in hand. Exit: a decision recorded in an ADR. If one key is chosen, the
   computational joint statement is the gap to close.
4. A `net.Conn` wrapper in the style of brontide's, if the package is to be
   tried inside lnd.
5. Extend the Goose proofs from the helpers to the acts: `rotateKey` against
   HKDF's contract, the symmetric state, then `GenActOne` through
   `RecvActFour` against the act functions the vector check runs. Exit: each
   act's spec in `docs/formal/goose/Audit.lean`, `make goose` passing.
   In VCVio, prove `hop_kem` and `hopB` to `hopE`, so the secrecy bound
   stands without hypotheses. Exit: `initiator_key_secrecy` with no Hop
   hypothesis in `docs/formal/vcvio/PqNoiseVCV/Axioms.lean`.
6. Extend the EasyCrypt proof towards authentication, and then towards a
   channel-security statement that includes the responder's first flight. Exit: lemmas checked by
   `make easycrypt` with their limits stated in its README.

The formal gates, none part of `make check`: `make proverif` (ProVerif 2.05,
under a minute), `make proverif-shared-key` (ProVerif 2.05, about nine
minutes), `make lean` (Lean `v4.36.0` through elan, seconds),
`make easycrypt` (EasyCrypt with Alt-Ergo, seconds), `make goose
PERENNIAL=<checkout at 4b18a8f>` (about 30 seconds once Perennial is built),
and `make vcvio` (VCVio's packages must be present; about 31 seconds once
they are built).
