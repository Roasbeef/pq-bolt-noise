---
title: Open questions
type: questions
updated: 2026-12-21
sources: [docs/adr/004-mandatory-hybrid-separate-keys.md, docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/002-noise-draft-x1kmlkem.md, docs/next.md, docs/design.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, docs/formal/easycrypt/README.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md]
---

# Open questions

What has not been decided, built or verified. Each entry is written to stand
alone, so it can be filed as an issue. For what has been decided, start at
the [overview](overview.md). When one is settled, move the answer to the page
it belongs on, record it under [adr/](../adr/README.md) if it has lasting
consequences, and delete the entry here.

## Owner decisions

**Node URI format.** XK needs the responder's whole public key before act
one, 1,250 bytes for the mandatory suite where a URI carries 33 today, and act
one cannot encapsulate to a hash. The owner's direction (2026-12-21) is a
short form: the URI carries a hash that commits to the node's keys, each
implementation keeps a local address book from that hash to the full keys, and
the keys are checked against the hash before act one. Gossip fills the book for
announced nodes, and a node that only dials out needs no URI, since its key
travels in act three. pq-lightning-gossip's 32-byte node id, a hash of the
node's P-521 and SHRINCS signing keys, could be that hash: those keys sign the
KEM keys, so a KEM key can rotate without changing the URI.

Three things are open. What the hash covers: the node id, or the KEM keys
themselves, which would make a URI stale at each rotation. How the first
connection to an unannounced node works when its keys are not in the book:
fetching them from the node in the clear gives up BOLT 8's property that a
responder never reveals its identity to a peer that does not already know it,
unless the peer first shows that it knows the hash, and no such step is
designed; the alternative is the whole key in the URI (a binary QR code holds
2,953 bytes, so Kaiburr-1792 at 2,720 barely fits). And how a stale entry is
noticed, since an old signed KEM key still checks out after it is replaced.
Blocks: any wallet or node-connect flow for unannounced nodes that accept
connections. Discussed in [node keys](concepts/node-keys-and-discovery.md),
[next.md](../next.md) and ADR-001.
Tracked in [#2](https://github.com/Roasbeef/pq-bolt-noise/issues/2).

**Version byte of the mandatory suite.** The mandatory suite is
`ML-KEM-768+P521packed`
([ADR-004](../adr/004-mandatory-hybrid-separate-keys.md)), but no version
byte is reserved. The vectors use version 1 as a placeholder. A version
other than 0 makes a BOLT 8 node fail on the first byte of act one and lets
a node that speaks both protocols tell them apart. The Lean and EasyCrypt
work found independently that the version byte is compared but never hashed
into the transcript (`transcript_version` in the [Lean
model](../formal/lean/README.md)). With one suite that is harmless, since a
changed byte only aborts; with several versions sharing a protocol name, the
transcript hash could not tell them apart. Blocks: a final spec and
interoperation. Discussed in the spec's "Suites" and "Not yet specified",
and in [KEM requirements](concepts/kem-requirements.md). Tracked in
[#3](https://github.com/Roasbeef/pq-bolt-noise/issues/3).

**Review of ADR-001 and the choices table.** The pattern and the message flow
were accepted through ADR-002. The other rows of the spec's choices table are
not ruled on: two AEAD calls in act three, the tag before the split in act
four, one KEM for both roles, and SEEC as a recommendation. Blocks:
treating the wire format as settled. Discussed in ADR-001 and
[next.md](../next.md).
Tracked in [#5](https://github.com/Roasbeef/pq-bolt-noise/issues/5).

## Verification and implementation gaps

**Whether Post Quantum Noise's proof carries over.** The spec departs from
the paper's generated pseudocode in the points of its "Choices the source
does not settle" table, and nobody has checked that the computational proof
applies to those choices. The proofs in the paper were not read here. The
[EasyCrypt proof](../formal/easycrypt/README.md) proves one narrow property
directly, initiator key secrecy for one session on each side, and lists the
departures that would matter to a full proof. As stated it does not apply to
the mandatory suite, because it assumes that Diffie-Hellman key generation
always returns and P-521 can reject a seed. It gives the responder's P-521
key away, so nothing proves what the P-521 half adds if ML-KEM breaks.
Blocks: any claim of computational security. Discussed in
[security properties](concepts/security-properties.md) and the spec.
Tracked in [#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6).

**Key indistinguishability stops at the initiator's acceptance.** The spec
lets the responder send transport messages in the same flight as act four,
so one transport key may already have encrypted data before the initiator
accepts. The [EasyCrypt proof](../formal/easycrypt/README.md) states the
initiator's keys at acceptance in a run where nothing has been encrypted
under them, and leaves out the responder's split and its first flight. A
key that has encrypted something the adversary saw is not indistinguishable
from random in any model, so a full proof of the keys' secrecy has to be a
channel-security statement that includes that flight. The spec's Security
considerations record this as a limit of the analysis and no normative rule
changed. Blocks: any claim that the responder's first transport messages are
protected computationally. Discussed in the EasyCrypt README (departures,
row 3) and [next.md](../next.md).
Related to [#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6).

**An independent implementation.** The vectors are self-generated, so a
shared misreading of the spec would pass. Part of this is now covered: the
handshake pattern and key schedule are tied to the Noise ML-KEM draft's
vectors, two plain and two hybrid, through a second implementation in
`draft_test.go` written in this repository. What nobody else has checked is
the framing, the version byte, the prologue, the parity bit of packed P-521
and pq-sphinx's hybrids. A second implementation that
consumes `testdata/vectors.json` and reproduces every field is the handoff's
second step. Blocks: calling the spec unambiguous. See
[testing](implementation/testing.md).
Tracked in [#7](https://github.com/Roasbeef/pq-bolt-noise/issues/7).

**A `net.Conn` wrapper.** Not built. Needed if the package is to be tried
inside lnd, in the style of brontide's. Blocks: interoperation tests with
lnd. See the [code map](implementation/code-map.md).
Tracked in [#8](https://github.com/Roasbeef/pq-bolt-noise/issues/8).

**Timing and zeroization.** The KEM code is pq-sphinx's and libp521's and has
had no constant-time audit here, and secrets are not zeroized. The explicit-failure
timing argument in the spec is not measured. Blocks: any deployment claim.
Discussed in the README and the spec.
Tracked in [#9](https://github.com/Roasbeef/pq-bolt-noise/issues/9).

**Dual-stack negotiation.** How a node that speaks both BOLT 8 and this
protocol chooses between them. The version byte is the only mechanism the
documents mention. Blocks: a migration path. Discussed in the spec's "Not yet
specified".
Tracked in [#11](https://github.com/Roasbeef/pq-bolt-noise/issues/11).

**Denial of service.** Act one is 2,421 bytes for the mandatory suite and
costs the responder an ML-KEM decapsulation and a P-521 exchange before
anything is authenticated. No cheaper first act or cookie is specified. The
design draft thinks a cheaper act one is probably not needed, from lattice
decapsulation costs of tens of microseconds in pq-sphinx's benchmarks, which
were not rerun here and leave out P-521. Blocks: a deployment decision.
Discussed in the design draft, the spec's Security considerations and
[next.md](../next.md). Tracked in
[#12](https://github.com/Roasbeef/pq-bolt-noise/issues/12).

**Machine-checked proofs left to do.** The Goose proofs cover five helpers and
not `rotateKey` or the acts
([#23](https://github.com/Roasbeef/pq-bolt-noise/issues/23)), and five of the
eight VCVio game steps are stated and not proved
([#24](https://github.com/Roasbeef/pq-bolt-noise/issues/24)).

## Housekeeping

**Committed rapid failure files.** `testdata/rapid/TestBitFlipProperty/`
holds four `.fail` files, committed in `5f3c51e`, recording a run on
2026-12-07 at 18:14 in which `TestBitFlipProperty` expected `ErrVersion` and
got nil for act 1 bit 0. No document mentions them. The test passes now, so
they look like leftovers from an earlier version of the test, which the rapid
library replays as regression cases. Whether to keep them is for the owner.
Tracked in [#14](https://github.com/Roasbeef/pq-bolt-noise/issues/14).