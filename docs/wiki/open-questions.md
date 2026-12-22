---
title: Open questions
type: questions
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, docs/adr/004-mandatory-hybrid-separate-keys.md, docs/adr/001-pqxk-four-acts.md, docs/next.md, docs/design.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, docs/formal/easycrypt/README.md, docs/formal/lean/README.md, docs/formal/goose/README.md, docs/formal/vcvio/README.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md, machine.go]
---

# Open questions

What has not been decided, built or verified. Each entry is written to stand
alone, so it can be filed as an issue. For what has been decided, start at
the [overview](overview.md). When one is settled, move the answer to the page
it belongs on, record it under [adr/](../adr/README.md) if it has lasting
consequences, and delete the entry here.

## Recently settled

**Connecting by node id** ([#2](https://github.com/Roasbeef/pq-bolt-noise/issues/2))
is settled and implemented. On 2026-12-21 the owner moved the handshake to
the Noise ML-KEM draft's `X1X1psk0+mlkem` and chose the hash of the
transport key, not of the identity keys, as the id: a node is reached as
`<transport id>@host:port`, and the id is act one's pre-shared key
([ADR-005](../adr/005-connect-by-node-id.md)). The answer is on the [node
keys](concepts/node-keys-and-discovery.md) and [pattern](concepts/pqxk-pattern.md)
pages. Since no signature takes part, the earlier sub-question of how a
signature on a transport key expires falls away. What the ruling leaves open
is below, under transport key rotation and recognizing a node.

## Owner decisions

**Rotating the transport key.** A transport id names one static key. A node
that replaces its transport key has a new id, and every URI with the old one
stops working. How long a node keeps its static transport key, and how peers
holding an old id learn the new one, is not specified (the spec's "Not yet
specified"). ADR-005 accepted this as the cost of the transport-key hash and
notes that an identity-key URI form could later resolve to a transport id
through gossip without a change to the handshake. Blocks: any node that
rotates its key while others hold its URI. Discussed in ADR-005 and [node
keys](concepts/node-keys-and-discovery.md). Not yet filed as an issue.

**Recognizing a node from act one.** Act one's tag is under a key derived
from the transport id and the nonce `r`, and `r` is sent in the clear. So a
passive watcher who records act one can try every transport id it knows, the
whole gossip graph included, and learn which node was dialed. BOLT 8 and
draft 0's `X1Kmlkem` give a watcher no such test. For an announced node the
address usually says as much; it matters most where the address does not
identify the node, as behind a shared proxy. The ProVerif model does not ask
about it, since it is a guessing attack on a public value. Whether it is
acceptable, or whether some use needs a mitigation, is not decided. Stated in
the spec's Security considerations and in ADR-005. Not yet filed as an issue.

**Version byte of the mandatory suite.** The mandatory suite is
`ML-KEM-768+P521packed`
([ADR-004](../adr/004-mandatory-hybrid-separate-keys.md)), but no version
byte is reserved. The vectors use version 1 as a placeholder. A version
other than 0 makes a BOLT 8 node fail on the first byte of act one and lets
a node that speaks both protocols tell them apart. The Lean and EasyCrypt
work on draft 0 found that the version byte is compared but never hashed
into the transcript. That is still so: the spec's handshake initialization
hashes only the protocol name and the prologue, and `checkAct` compares the
byte without hashing it. With one suite that is harmless, since a changed
byte only aborts; with several versions sharing a protocol name, the
transcript hash could not tell them apart. Blocks: a final spec and
interoperation. Discussed in the spec's "Suites" and "Not yet specified",
and in [KEM requirements](concepts/kem-requirements.md). Tracked in
[#3](https://github.com/Roasbeef/pq-bolt-noise/issues/3).

**Review of ADR-001 and the choices table.** The pattern was accepted
through ADR-005. The other rows of the spec's choices table, and the
departures from the paper that it carries over from draft 0, are not ruled
on: two AEAD calls for a static key and the payload after it, the tag
before the split in act four, one KEM for both roles, and SEEC as a
recommendation. Blocks: treating the wire format as settled. Discussed in
ADR-001 and [next.md](../next.md).
Tracked in [#5](https://github.com/Roasbeef/pq-bolt-noise/issues/5).

## Verification and implementation gaps

**Whether Post Quantum Noise's analysis carries over.** The pattern has the
tokens of the paper's pqXX with a pre-shared key added, and the pre-shared
key is public. Nobody has checked whether the paper's computational analysis
covers a pre-shared key, a public one, or this framing, and the paper's
pseudocode for pqXX (Algorithm 17) has not been compared with the pattern
line by line. The proofs in the paper were not read here. The Noise ML-KEM
draft has no proof. The [EasyCrypt proof](../formal/easycrypt/README.md) was
written for draft 0's `X1Kmlkem` and is being ported to the new pattern; its
README says what it covers. Blocks: any claim of computational security.
Discussed in [security properties](concepts/security-properties.md) and the
spec. Tracked in [#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6).

**Key indistinguishability stops at the initiator's acceptance.** The spec
lets the responder send transport messages in the same flight as act four,
so one transport key may already have encrypted data before the initiator
accepts. A key that has encrypted something the adversary saw is not
indistinguishable from random in any model, so a full proof of the keys'
secrecy has to be a channel-security statement that includes that flight.
The spec's Security considerations record this as a limit of the analyses
and no normative rule changed. Blocks: any claim that the responder's first
transport messages are protected computationally. Discussed in the
EasyCrypt README and [next.md](../next.md).
Related to [#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6).

**An independent implementation.** The vectors are self-generated, so a
shared misreading of the spec would pass. Part of this is covered: the
pattern, the pre-shared key and its nonce, and the key schedule are tied to
four of the Noise ML-KEM draft's `X1X1psk0+mlkem` vectors, two plain and two
hybrid, through a second implementation in `draft_test.go` written in this
repository. What nobody else has checked is the framing, the version byte,
the prologue, the transport id as the pre-shared key, the parity bit of
packed P-521 and pq-sphinx's hybrids. A second implementation that consumes
`testdata/vectors.json` and reproduces every field is still wanted. Blocks:
calling the spec unambiguous. See [testing](implementation/testing.md).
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

**Denial of service.** Act one is 1,283 bytes for the mandatory suite, and a
peer that does not know the transport id costs the responder two `HKDF`
calls and an AEAD check and gets nothing back. A peer that knows the id,
which for an announced node is anyone, makes the responder encapsulate once
and send act two, 2,437 bytes, before anything is authenticated, and can
then send an act three that the responder decapsulates. No cookie is
specified. The design draft judged a cheaper first act probably unnecessary
for draft 0, whose act one began with a decapsulation, from lattice costs in
pq-sphinx's benchmarks that were not rerun here. Blocks: a deployment
decision. Discussed in the spec's Security considerations, [act
sizes](concepts/act-sizes.md) and [next.md](../next.md). Tracked in
[#12](https://github.com/Roasbeef/pq-bolt-noise/issues/12).

**The formal workspaces other than ProVerif.** The [Lean
model](../formal/lean/README.md) and the [Goose
workspace](../formal/goose/README.md) are ported to the new pattern. The
[EasyCrypt proof](../formal/easycrypt/README.md) and the [VCVio
workspace](../formal/vcvio/README.md) are still of draft 0's `X1Kmlkem` and
not yet ported; each README says what it covers.
Issues [#23](https://github.com/Roasbeef/pq-bolt-noise/issues/23) (Goose
proofs of `rotateKey` and the acts) and
[#24](https://github.com/Roasbeef/pq-bolt-noise/issues/24) (the VCVio game
steps not yet proved) were filed against the old pattern. The [joint
ProVerif model](../formal/proverif/shared-key/README.md) stays on
`X1Kmlkem` on purpose, as its README explains.

## Housekeeping

**Committed rapid failure files.** `testdata/rapid/TestBitFlipProperty/`
holds four `.fail` files, committed in `5f3c51e`, recording a run on
2026-12-07 at 18:14 in which `TestBitFlipProperty` expected `ErrVersion` and
got nil for act 1 bit 0. No document mentions them. The test passes now, so
they look like leftovers from an earlier version of the test, which the rapid
library replays as regression cases. Whether to keep them is for the owner.
Tracked in [#14](https://github.com/Roasbeef/pq-bolt-noise/issues/14).
