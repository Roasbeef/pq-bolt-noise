# Log

Append-only record of ingests, queries, lints and changes. Each entry's
heading has the form `## [YYYY-MM-DD] kind | Title`.

## [2026-12-07] change | First design draft

`docs/design.md` written from memory of Post Quantum Noise, with sizes
worked out by hand from the pq-sphinx README.

## [2026-12-07] ingest | Post Quantum Noise, eprint 2022/539

The eprint PDF answered with a Cloudflare challenge; the author's copy dated
May 19, 2022 was read instead. Pointer and notes in
`docs/raw/2026-12-07-pq-noise-paper.md`. The pattern in the draft was
right. Two claims were wrong (IND-CPA for the ephemeral KEM; a symbolic
analysis in the paper) and one reason was not in the paper; the draft was
corrected and gained a corrections table. The paper's Algorithm 16 departs
from its own prose in three places and has one internal inconsistency;
these went into the spec's "Choices the source does not settle".

## [2026-12-07] change | Spec, implementation, vectors, model

Added `docs/spec/pq-transport.md`, the package `pqnoise` (`params.go`,
`cipher.go`, `machine.go`, `transport.go`, `seec.go`), `cmd/actsize`, the
tests, `testdata/vectors.json` for ML-KEM-768, DHKEM-secp384k1+ML-KEM-768
and DHKEM-P521+ML-KEM-768, two fuzz targets, the ProVerif model under
`docs/formal/proverif/`, ADR-001, `AGENTS.md`, the `Makefile` and the
MIT license copied from pq-sphinx.

The act sizes in the spec and the README are the output of `make sizes`.
They match the draft's hand-computed table in every cell.

The ProVerif model found one property the draft did not state: what the
responder sends in the flight of act four is not forward-secret against an
attacker that impersonated the initiator and later learns the initiator's
static key. The spec's authentication section now limits that flight.

A broken variant that leaves act one's static secret out of the chaining
key did not terminate in ten minutes, for the trace queries or for the
equivalence, and was replaced by variants that skip act two's tag check and
send act three's static key in the clear.

## [2026-12-07] change | Record the owner ruling on learning peer keys

Added a section to `docs/next.md`: peer static keys come from gossip, and
only the node URI case is left open.

## [2026-12-07] change | Bring the docs to the wiki layout

Added the layers pq-sphinx has: `docs/index.md` as the catalog, four more
pointers in `docs/raw/` (BOLT 8, the Noise framework, Delving Bitcoin 3338,
and pq-sphinx's `kem` package), and `docs/wiki/` with an overview, the open
questions, eight concept pages, five source pages and three implementation
pages. `AGENTS.md` gained "The wiki" section with the frontmatter, the link
rules and the ingest, query and lint workflows, and its layout block was
updated. `scripts/doc_check.sh` now also fails on a wiki page without
frontmatter or without an inbound link, besides one missing from the index.
No existing document, spec, ADR or code was changed in meaning. The raw
pointers record only what the existing documents say was read; where they do
not say, the pointer says it is unclear.

## [2026-12-07] lint | First wiki lint pass

Ran `make check`, `make sizes` and the extended doc check; all pass. Checked
the new pages against the spec, the design draft, the ADR, the handoff and the
README. Found four stale or inconsistent statements, recorded in
`docs/wiki/open-questions.md` and not edited in place: `docs/next.md` says
nothing is committed though four commits exist; `docs/design.md` says P-521 is
"being added" though it is implemented; the design draft's recommendations on
one key and the URI read as decisions beside an ADR and handoff that leave
them open; and four rapid `.fail` files from an earlier version of
`TestBitFlipProperty` are committed under `testdata/rapid/`. Confirmed that
the doc check fails on a page with missing frontmatter, one missing from the
index, and one with no inbound link, using throwaway pages that were removed.

## [2026-12-07] change | Expand the README

Added to `README.md` a "Why" section on what BOLT 8's handshake loses to a
quantum attacker and why pqXK was chosen over XK with the hybrid forward
secrecy extension, a section on the fourth act, a siblings section, a layout
tree, the link to the open questions and the GitHub issues, and a note that
the ProVerif results were not rerun. Reran `make check`, `make sizes` and
`make fuzz`; every number in the README matches their output. No spec, ADR or
code changed. Left unedited and noted in the report: `docs/next.md` still
names `fe3be1b` as the head and describes the wiki layer as uncommitted.

## [2026-12-08] change | Merge the second formal verification round

Merged three branches into `fv2-round` with `git merge --no-ff`, in order.
`fv2-stages` adds `docs/formal/lean/`: a Lean 4 model of the handshake with
state indexed by role and stage, functional theorems (correctness given KEM
round trips, transcript agreement, rejection of altered acts given named
collision and forgery events, the nonce and rekey schedule), and a check of
the hash chain, split and transport against `testdata/vectors.json`;
`make lean`. `fv2-comp` adds `docs/formal/easycrypt/`: a computational,
classical proof that the initiator's transport keys at acceptance cannot be
told from random while the responder's static key is secret, for one
session on each side; `make easycrypt`. `fv2-sharedkey` adds
`docs/formal/proverif/shared-key/`: a joint symbolic model with pq-sphinx's
onion under one static KEM key, with broken variants;
`make proverif-shared-key`. The only conflicts were in the `Makefile`'s
`.PHONY` line and target block, resolved by union.

Updated `docs/next.md` (the tree table, what was verified, four findings
under what is open, and what to do next), this index, `AGENTS.md`'s layout
and gates, the README's verification section, layout and checks, the
ProVerif README's "One honest key per role" paragraph, the security
properties, node keys, open questions and code map pages, and the spec's
security considerations. The spec gained one paragraph that links the
three new pages and states, as a limit of the analysis, that key
indistinguishability stops at the initiator's acceptance because the
responder may send transport messages with act four; no normative rule
changed. The findings recorded: the version byte is never hashed into the
transcript (#3); the acceptance limit (#4, #6); what the EasyCrypt result
does not reach (#6); and the joint model's results on one key or two (#1),
left to the owner.

`make check`, `make lean` and `make easycrypt` were run after the merge and
exited 0. `make proverif-shared-key` takes about nine minutes and was not
rerun; its results are those its README records for 2026-12-08.

## [2026-12-09] lint | After the second formal verification round

Ran `make check` before and after, and `make sizes`; the act size tables in
the README and the wiki still match its output. Compared every page that
describes the EasyCrypt result and the shared-key ProVerif model with
`docs/formal/easycrypt/README.md` and `docs/formal/proverif/shared-key/README.md`:
the README, the handoff, the security properties page, the spec's security
considerations, the index and the open questions page agree with them on
scope, assumptions and exclusions. Fixed four stale spots. `docs/next.md`
said the work was committed on `main` up to `fe3be1b` and that the merge of
`fv2-round` was local and not pushed; `main` was at `701be30` and pushed, so
the opening was rewritten, and the `make check` row now records the run of
this pass. The overview's "How far it is checked" section named only the
tests and the first ProVerif model, and now names the joint model, the Lean
model and the EasyCrypt proof with their scope. The design draft still asked
for the shared-key model as future work, and now points to it. The README's
EasyCrypt paragraph gained the limit that the statement stops at the
initiator's acceptance. Added one open question, that key
indistinguishability stops at the initiator's acceptance because the
responder may send transport messages with act four, citing the EasyCrypt
README. Checked every open issue (#1 to #14) against the open questions
page: all have entries, and none is already decided. Left alone: the four
rapid `.fail` files (#14), still committed. The formal gates were not run.

## [2026-12-21] ingest | The Noise ML-KEM draft and the hybrid Noise post

Filed pointers under `docs/raw/` and source pages for the Noise project's
ML-KEM draft (read at `10c739fd`) and the blog post on hybrid Noise. The draft
defines this repository's pattern as X1Kmlkem, with `e` before `skem` in the
first message, where Post Quantum Noise has `skem, e`.

## [2026-12-21] change | Act one and the protocol name follow X1Kmlkem

Act one is now `version || e || ct || tag` and the protocol name
`Noise_X1Kmlkem_<kem>_ChaChaPoly_SHA256`, the KEM's name less its hyphens
([ADR-002](adr/002-noise-draft-x1kmlkem.md), with an addendum in ADR-001). No
size changed. `testdata/vectors.json` was regenerated on purpose. Added
`draft_test.go` and `testdata/noise-mlkem-draft.json`: a second implementation
of the pattern reproduces two of the draft's vectors and then agrees with the
package for all 14 schemes.

The ProVerif, Lean and EasyCrypt files were changed to the new order. Rerun on
this date: `make proverif` (eight variants matched, 40 seconds), `make lean`,
`make easycrypt` and `make proverif-shared-key` (ten variants matched, 591
seconds). `make fuzz` ran 30 seconds per target with no failure. Two tests that
build act one by hand kept passing with the old field order for the wrong
reason and were corrected; act one's rejecting checks were then removed one at
a time and each removal failed a test. The full mutation pass and the Lean
"checks that bite" table were not rerun.
Updated the spec, README, handoff, index, design draft's note and the wiki
pages that named the pattern or the order. The open question on protocol name
characters is settled (#10) and replaced by one on the draft's hybrid format.
Recorded the owner's ruling that P-521 points use libp521's packed form.

## [2026-12-21] change | The Noise draft's hybrids with packed P-521

Added the `hybrid` package with `ML-KEM-768+P521packed` and
`ML-KEM-1024+P521packed`, the handshake's own `KEM` interface and
`FromScheme`, a vector for the 768 hybrid, and two more of the draft's
vectors (its ML-KEM+P521 ones), reproduced with an x-only P-521 that exists
only in the tests. New ADR-003 and an addendum to ADR-002. The spec gains a
Hybrid KEMs section and new size rows; the KEM requirements, open questions,
code map, testing, act sizes, overview, security properties and draft
source pages changed with it. The Lean hybrid gained `concatComb` and the
vector check expects four vectors. The EasyCrypt proof now models the hybrid
as ML-KEM plus an abstract DH whose secret key the adversary holds, with
`IkmGame` in place of `Ext`. Gates: `make check`, `make fuzz`, `make lean`,
`make easycrypt` (13.4 s), all exit 0. ProVerif was not rerun: its model
keeps one abstract KEM and did not change.

## [2026-12-21] change | Review fixes for the draft hybrids

Two read-only reviews of pull request #21 found no wrong bytes and no
accepted bad input. Fixed from them: the README's usage line, which no longer
compiled; the spec's KEM requirements, which said every KEM must be IND-CCA
while its own hybrids are not, now put that requirement on the ML-KEM half;
the spec's and README's summaries of the EasyCrypt result; a stale
`kem.Scheme.Name`. Six rejection checks in `hybrid` had tests that still
passed with the check removed; the tests now use empty inputs and a key from
a twin instance, and a mutation run killed all seven removals. The draft
hybrid joined the bit flip schemes. `hybrid` coverage is 93.9%.


## [2026-12-21] change | Goose workspace with first body proofs

Added `docs/formal/goose`, a Goose translation of the package checked
against a pinned Perennial (`4b18a8f4bb14e57a2eec31007f881afa45711f2e`,
Lean 4.34.1), following libp521's `lean-goose` layout. `check.sh`, run by
`make goose PERENNIAL=...` and not part of `make check`, regenerates the
translation and compares it byte for byte, compiles the needed Lean model
files under Perennial's Lean, compiles the proofs, and runs an axiom audit.
Proved: `nonceBytes` (tied to `Harness.nonce`), `advance` (tied to
`Cipher.advance`, with `rotateKey` taken as a specified callee),
`checkAct`, `expect` and `finish`. Trusted: the four interface-only
packages, `RotateKeySpec`, `noiseReady` and the package initializer. The
`kem` config is pq-sphinx's, copied unchanged. One run took 30.395 s of wall
time with Perennial already built.

## [2026-12-21] change | The Lean model runs the handshake against the vectors

Each vector now records every KEM output of its run: the ephemeral key seed
and public key, and for the encapsulations of acts one, two and four the key,
seed, ciphertext and shared secret (88 added lines in `testdata/vectors.json`,
none removed; acts unchanged). The Lean check replays them through
`replayKEM` and runs `handshake`, all eight act functions, which gives the
four Go acts byte for byte and the recorded transport keys and final hash on
both ends. To build a `Suite` on the executable ChaCha20-Poly1305, `dec_enc`
moved out of `AEAD` into the hypothesis `AEAD.Correct` of the theorems that
use it. A swap of `mixKey`'s two outputs, which every theorem and earlier
check accepted, now fails the build.

## [2026-12-21] change | The EasyCrypt games in VCVio

Added `docs/formal/vcvio/`, a Lean 4.36.0 workspace on the VCVio commit
libp521's `lean-vcv` pins, with its dependencies copied from there rather
than fetched. It restates the KX game, the IND-CCA, `IkmGame` and `MuGame`
assumptions, the key schedules and the reductions of the EasyCrypt proof,
and proves three of its eight game steps again: `hop_final`, `hopA` and
`hop_sched`. The other five (`hop_kem`, `hopB` to `hopE`) are stated as
propositions, and `initiator_key_secrecy_of_hops` derives the restated
target from them. An axiom check in the build found only `propext`,
`Classical.choice` and `Quot.sound` under all thirteen listed theorems. A
build of the workspace's own modules took 30.7 seconds of wall time.
`make vcvio` runs it and is not part of `make check`. `make doc-check` now
skips `.lake` directories, which hold third-party Markdown.

## [2026-12-21] change | The three formal workspaces merged and described

The branches `goose-workspace` and `vcv-workspace` were merged into
`lean-goose-vcv`. On the merged tree `make check`, `make lean`,
`make goose PERENNIAL=../perennial-goose` (30.2 s) and `make vcvio` pass.
The handoff, the README and AGENTS.md now describe both workspaces, and the
handoff's next step is the Goose proofs of the acts and the five unproved
VCVio steps.

## [2026-12-21] change | Review fixes for the formal workspaces

Two read-only reviews of pull request #22 found no check that cannot fail and
no hypothesis that empties a theorem. Fixed from them: a module doc in
`Handshake.lean` and one in the Goose `PkgInit.lean` that predated this
branch's checks, the wiki overview and security-properties pages, the
wording of what the replay check shows about seeds, `AEAD.Correct` in the
correctness summaries, `kem` in the handoff's trusted list, and the VCVio
README's lead-in to its table. `TestVectors` now also requires both readers
to end where the machines' did, so an extra draw fails `make check` and not
only `make lean`; a late extra draw on the responder's reader fails it.

## [2026-12-21] change | Mandatory hybrid suite and separate keys

The owner ruled that the transport is fully hybrid, with
`ML-KEM-768+P521packed` mandatory, and that the static transport key is a
separate key pair from the pq-sphinx onion key. Recorded in ADR-004. Updated
the spec's "Not yet specified" list, the handoff, the open questions page
(the one-key entry and the hybrid entry removed, the version byte entry
narrowed), the node keys, KEM requirements and security properties pages,
the joint ProVerif model's README and the root README. The version byte stays
unassigned. No code or vectors change.


## [2026-12-21] lint | Documentation review, and a shorter README

Every document outside `docs/raw/` was read against the code and the newer
decision records. The README is rewritten and shorter, with the mandatory
suite, the separate keys and ADR-002 to ADR-004. Corrected: the spec said no
suite was assigned, and now states the mandatory suite as a requirement and
keeps only the version byte open; the handoff described merged branches and
the earlier EasyCrypt assumptions; the design draft is marked superseded and
loses the sections the spec, the code map and ADR-004 replace; ADR-001,
ADR-003 and ADR-004 have dated addenda. ADR-004's addendum records that the
EasyCrypt result does not apply as stated to the mandatory suite, which its
README already said. The open questions page drops the design draft's
recommendations (#13), which ADR-004 and the design draft's header now
answer, and gains the EasyCrypt gap and issues #23 and #24. Repeated text is
cut across the wiki and the formal READMEs. No code, vectors or models
change. `make check` passes; no formal gate was rerun.

## [2026-12-21] change | The first flight is settled, and a direction for node URIs

The spec now says that before the initiator is authenticated a responder may
send its `init` and nothing else, where it said nothing it would not send to
any peer claiming the key. BOLT 1's `init` requirements, read today, already
make a node wait for its peer's `init` before it sends any other message, so
the question of what may ride with act four (#4) leaves the open list. The
node URI entry (#2) first recorded a local address book as the way from a
hash to a node's keys; the entry below replaces it. The README writes the
handshake
pattern on separate lines, as the spec does. No code, vectors or models
change.

## [2026-12-21] change | ADR-005, connecting with only the node id

The owner chose to move to the Noise draft's `X1X1mlkem` with `psk0`, where the
pre-shared key is the node id. A URI is then `node_id@host:port` for any node.
ADR-005 records why the id authenticates nobody, why the initiator has to check
the received key before act three, what each choice of hash costs, and that a
watcher who knows an id can recognize it in act one. The act sizes in it are
arithmetic. The draft was read again at `10c739fd` for the pattern and its PSK
rule. Nothing is implemented: the spec, code, vectors and models are unchanged.

## [2026-12-21] change | The wiki moves to X1X1psk0+mlkem

The spec, code, vectors and ProVerif model moved to `X1X1psk0+mlkem` with
the transport id as the pre-shared key (ADR-005, now accepted and
implemented). This entry brings the wiki and the index up to them and
ingests `docs/raw/2026-12-21-noise-mlkem-draft-psk.md`, which gets its own
source page. The size table on the act sizes page is from `make sizes`
today: 7,360 bytes in total for the mandatory suite, where `X1Kmlkem` took
6,062. Coverage, 99.5% of the handshake package's statements, and the two
uncovered statements are from `go test -cover` today. `make fuzz` ran 30
seconds per target on the current code, no failure. Removing the check of
act two's key against the transport id, in a copy of the tree, makes
`TestImpostorOwnKey` fail. ProVerif was not run; its results are copied
from its README, whose total wall time is still a placeholder. The Lean,
EasyCrypt, Goose and VCVio workspaces are being ported by others, so the
wiki says only that and points to their READMEs; the shared-key model stays
on `X1Kmlkem` on purpose.

Pages touched:

- `docs/wiki/sources/noise-mlkem-draft-psk.md`, new: the second reading of
  the draft, the psk modifier and its nonce, the four new vectors.
- `docs/wiki/sources/noise-mlkem-draft.md`: the current pattern, draft 0's,
  and both pointers.
- `docs/wiki/concepts/pqxk-pattern.md`: retitled "The X1X1psk0+mlkem
  pattern", with what the pre-shared key does and a paragraph on `X1Kmlkem`
  and why it was left. The file name is kept.
- `docs/wiki/concepts/four-acts-and-initiator-authentication.md`: the new
  act contents, act one's cost, the responder authenticated after act four.
- `docs/wiki/concepts/act-sizes.md`: the new formulas and table.
- `docs/wiki/concepts/node-keys-and-discovery.md`: retitled "Node keys and
  how a node is reached"; the transport id in a URI and its link to the
  node id.
- `docs/wiki/concepts/security-properties.md`: the new ProVerif results; the
  other workspaces as being ported.
- `docs/wiki/concepts/kem-requirements.md`: the protocol name, the hybrid
  argument from the spec, the failure-handling argument moved to act two.
- `docs/wiki/concepts/bolt8-symmetric-layer.md`: `MixKeyAndHash` and the
  protocol name.
- `docs/wiki/implementation/proverif-model.md`: the rewritten model, its
  fourteen variants and the six broken ones.
- `docs/wiki/implementation/testing.md`: the renamed and new tests, the new
  draft vectors, coverage and fuzzing today.
- `docs/wiki/implementation/code-map.md`: `id.go`, the two constructors,
  `ErrTransportID`.
- `docs/wiki/open-questions.md`: connecting by node id closed with the
  ruling; transport key rotation and recognizing a node from act one added;
  denial of service and the formal workspaces updated.
- `docs/wiki/overview.md`, `docs/wiki/sources/pq-noise-paper.md`,
  `docs/wiki/sources/bolt8-transport.md`,
  `docs/wiki/sources/delving-3338-base-layer.md`: the pattern named and
  described as it now is.
- `docs/index.md`: the spec, ADR-001, ADR-002, ADR-005 and formal entries,
  the retitled pages, the new source page and raw pointer.

Found and not fixed here, since they are outside the wiki: `docs/next.md`
still describes `X1Kmlkem` as the handshake; the README gives coverage as
99.7%, where `go test -cover` gives 99.5% today; the ProVerif README's wall
time reads `WALLTIME`; and the first draft pointer says two vectors were
copied, where the second says four were replaced.

## [2026-12-21] change | X1X1psk0+mlkem implemented, with the transport-key hash

The owner chose the hash of the transport key as the node URI's id, over
the hash of the identity keys, and ADR-005 now records the ruling and is
implemented. The Go acts, `id.go`, `mixKeyAndHash`, the tests and
`testdata/vectors.json` (regenerated on purpose with `make vectors`) are of
`X1X1psk0+mlkem`. `testdata/noise-mlkem-draft.json` now holds four of the
draft's `X1X1psk0+mlkem` vectors in place of the `X1Kmlkem` ones, filed as
`docs/raw/2026-12-21-noise-mlkem-draft-psk.md`. The spec is draft 1, with a
transport id section, new act sizes from `make sizes` (7,360 bytes for the
mandatory suite), and the passive-watcher weakness under security
considerations. ADR-001, ADR-002 and the ADR index gained addenda; the
README and the design draft's header follow.

The ProVerif model was rewritten: fourteen variants, all matching (439.5
seconds of wall time with other jobs running). Three broken variants that
did not finish in ten minutes were dropped, and the README says which. The
shared-key model now runs on copies of the X1Kmlkem libraries in
`shared-key/x1kmlkem/`, and its ten variants still match. The Lean model and
the Goose workspace were ported (`make lean` and `make goose` pass); Goose
needed `newMachine` to copy the id through a local and a declarations-only
`encoding/hex`. The EasyCrypt proof and the VCVio workspace are not ported
yet; the README, the spec and the VCVio README say so.

## [2026-12-22] change | EasyCrypt and VCVio ported, and the act-two query fixed

The EasyCrypt proof is ported to `X1X1psk0+mlkem` with no admit, and `make
easycrypt` passes (38.7 s wall). The reduction now goes through act three's
ciphertext, under a chaining key the adversary can compute, so the fixed-salt
`Ikm` assumption became `Dual`, the bound gained a second-preimage term on
the transport id, and one chain level was dropped. The development now needs
Z3 as well as Alt-Ergo. Removing the id check in the game makes `Secrecy.ec`
fail at line 846. The VCVio workspace restates the same games, three steps
proved and five as hypotheses, and `make vcvio` passes with only Lean's three
axioms.

Review of the previous change found that ProVerif's act-two query compared
the hash after act two with the hash after act one, so it was false for
every trace. `IAct2` now carries act one's hash. All fourteen variants match:
eleven in a full run on a loaded machine, and three rerun alone after hitting
the ten-minute limit. The README, the spec, the index, the overview, the
security properties and open questions pages, AGENTS.md and next.md now
describe both ports. After a second review, `reach.pv` was added as a
fifteenth variant (about six seconds) whose results flip if the event goes
back to the later hash, and the docs now say the EasyCrypt bound does not
apply as stated to the mandatory hybrid and that `Dual` is stronger than
HMAC's published dual-PRF property.
