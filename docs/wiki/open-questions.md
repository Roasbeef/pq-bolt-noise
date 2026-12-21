---
title: Open questions
type: questions
updated: 2026-12-21
sources: [docs/adr/002-noise-draft-x1kmlkem.md, docs/next.md, docs/design.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, docs/formal/easycrypt/README.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md]
---

# Open questions

What has not been decided, built or verified. Each entry is written to stand
alone, so it can be filed as an issue. For what has been decided, start at
the [overview](overview.md). When one is settled, move the answer to the page
it belongs on, record it under [adr/](../adr/README.md) if it has lasting
consequences, and delete the entry here.

## Owner decisions

**One static KEM key or two.** Whether the transport static KEM key is also
the pq-sphinx onion key. One key saves a public key (1,184 bytes for
ML-KEM-768) in every `node_announcement`. The design draft recommends one
key, conditional on modelling it, because an IND-CCA KEM stays secure under a
decapsulation oracle and the two protocols derive keys under different
labels. A joint ProVerif model with one key used by both protocols finds no
attack; without the key separation and with the onion's replay tag
published, it breaks responder authentication. That is symbolic only, and
joint security in a computational model is unproven. Blocks: the layout of
`node_announcement` and the choice of key types. Discussed in
[node keys](concepts/node-keys-and-discovery.md), the design draft's "Node
identity and keys", [next.md](../next.md) and the
[joint model's README](../formal/proverif/shared-key/README.md). The choice
is the owner's.
Tracked in [#1](https://github.com/Roasbeef/pq-bolt-noise/issues/1).

**Node URI format.** XK needs the responder's whole public key before act
one. Gossip supplies it (owner ruling of 2026-12-07), so the open case is a
node that was never announced and is reached by URI: 1,184 bytes for
ML-KEM-768 where a URI carries 33 today. Options: the whole key in the URI
(a binary QR code holds 2,953 bytes, so Kaiburr-1792 at 2,720 barely fits);
a hash of the key plus a fetch of the key in the clear; or a hash plus the
pqXX pattern, in which the responder sends its key. The last two give up
BOLT 8's property that a responder never reveals its identity to a peer that
does not already know it. The draft recommends the whole key and XK only;
ADR-001 keeps XK and leaves the URI open. Blocks: any wallet or node-connect
flow for unannounced nodes. Discussed in
[node keys](concepts/node-keys-and-discovery.md), [next.md](../next.md) and
ADR-001.
Tracked in [#2](https://github.com/Roasbeef/pq-bolt-noise/issues/2).

**Mandatory suite and version byte.** No suite is assigned and no version
byte is reserved. The vectors use version 1 as a placeholder. A version other
than 0 makes a BOLT 8 node fail on the first byte of act one and lets a
node that speaks both protocols tell them apart. The transport should use the
suite the onion uses, so this is tied to the same open decision in pq-sphinx.
The Lean and EasyCrypt work found independently that the version byte is
compared but never hashed into the transcript (`transcript_version` in the
[Lean model](../formal/lean/README.md)). With one suite that is harmless,
since a changed byte only aborts; with several versions sharing a protocol
name, the transcript hash could not tell them apart.
Blocks: a final spec and interoperation. Discussed in the spec's "Suites" and
"Not yet specified", and in [KEM requirements](concepts/kem-requirements.md).
Tracked in [#3](https://github.com/Roasbeef/pq-bolt-noise/issues/3).

**The responder's first flight.** The ProVerif model shows that what the
responder sends with act four is not forward-secret against an attacker who
claimed the initiator's key and later obtains it. The spec limits that flight
to what the responder would send to anyone claiming the key, and allows its
`init`. Whether `init` alone is acceptable there is for the owner. Blocks:
the final text of the spec's Authentication section. Discussed in
[four acts](concepts/four-acts-and-initiator-authentication.md) and
[next.md](../next.md).
Tracked in [#4](https://github.com/Roasbeef/pq-bolt-noise/issues/4).

**Review of ADR-001 and the choices table.** ADR-001 is "accepted for the
draft; the owner has not ruled". The first step in the handoff is an owner
review that ends with the status changed to accepted or amended. Blocks:
treating the wire format as settled. Discussed in ADR-001 and
[next.md](../next.md).
Tracked in [#5](https://github.com/Roasbeef/pq-bolt-noise/issues/5).

## Verification and implementation gaps

**Whether Post Quantum Noise's proof carries over.** The spec departs from
the paper's generated pseudocode in the points of its "Choices the source
does not settle" table, and nobody has checked that the computational proof
applies to those choices. The proofs in the paper were not read here. The
[EasyCrypt proof](../formal/easycrypt/README.md) proves one narrow
property directly for the spec, initiator key secrecy for one session on
each side, and lists the departures that would matter to a full proof.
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
Related to [#4](https://github.com/Roasbeef/pq-bolt-noise/issues/4) and
[#6](https://github.com/Roasbeef/pq-bolt-noise/issues/6), which next.md
cites for it; neither has this question as its own title.

**An independent implementation.** The vectors are self-generated, so a
shared misreading of the spec would pass. Part of this is now covered: the
handshake pattern and key schedule are tied to the Noise ML-KEM draft's
vectors for plain ML-KEM, through a second implementation in `draft_test.go`
written in this repository. What nobody else has checked is the framing, the
parameters and the hybrids. A second implementation that
consumes `testdata/vectors.json` and reproduces every field is the handoff's
second step. Blocks: calling the spec unambiguous. See
[testing](implementation/testing.md).
Tracked in [#7](https://github.com/Roasbeef/pq-bolt-noise/issues/7).

**A `net.Conn` wrapper.** Not built. Needed if the package is to be tried
inside lnd, in the style of brontide's. Blocks: interoperation tests with
lnd. See the [code map](implementation/code-map.md).
Tracked in [#8](https://github.com/Roasbeef/pq-bolt-noise/issues/8).

**Timing and zeroization.** The KEM code is pq-sphinx's and has had no
constant-time audit, and secrets are not zeroized. The explicit-failure
timing argument in the spec is not measured. Blocks: any deployment claim.
Discussed in the README and the spec.
Tracked in [#9](https://github.com/Roasbeef/pq-bolt-noise/issues/9).

**The draft's hybrid format.** The Noise ML-KEM draft forms a hybrid as
ML-KEM first with an x-only NIST curve point, and mixes the two raw secrets
into the chaining key by concatenation. pq-sphinx's hybrids, used here, put the
curve first and combine the secrets with a PRF. Following the draft exactly
would make `MLKEM768+P521` interoperable with other Noise libraries, and
concatenating the secrets takes away
the assumption that the hybrid is an IND-CCA KEM by itself, on which the
EasyCrypt proof rests. The owner ruled on 2026-12-21 that P-521 points are not sent
x-only: libp521's packed form carries the y parity in one of the seven spare
bits of the same 66 bytes. A suite built that way has a different encoding from
the draft's `MLKEM768+P521`, so it needs a name of its own. See
[ADR-002](../adr/002-noise-draft-x1kmlkem.md) and
[KEM requirements](concepts/kem-requirements.md).

**Dual-stack negotiation.** How a node that speaks both BOLT 8 and this
protocol chooses between them. The version byte is the only mechanism the
documents mention. Blocks: a migration path. Discussed in the spec's "Not yet
specified".
Tracked in [#11](https://github.com/Roasbeef/pq-bolt-noise/issues/11).

**Denial of service.** Act one is 2,289 bytes for ML-KEM-768 and costs the
responder one decapsulation before anything is authenticated. No cheaper
first act or cookie is specified. The design draft thinks a cheaper act one
is probably not needed, from decapsulation costs of tens of microseconds in
pq-sphinx's benchmarks, which were not rerun here. Blocks: a deployment
decision. Discussed in the design draft, the spec's Security considerations
and [next.md](../next.md).
Tracked in [#12](https://github.com/Roasbeef/pq-bolt-noise/issues/12).

## Stale or inconsistent statements in the existing documents

Found while building this wiki on 2026-12-07. Two were plain staleness and
were corrected the same day: the handoff said nothing was committed, and the
design draft described P-521 as being added to pq-sphinx. The two below need
a ruling.

**Recommendation against ruling.** The design draft recommends one key and
the whole key in the URI. The ADR and the handoff leave both open. These are
not a contradiction, but a reader of the draft alone could take the
recommendations as decided.
Tracked in [#13](https://github.com/Roasbeef/pq-bolt-noise/issues/13).

**Committed rapid failure files.** `testdata/rapid/TestBitFlipProperty/`
holds four `.fail` files, committed in `5f3c51e`, recording a run on
2026-12-07 at 18:14 in which `TestBitFlipProperty` expected `ErrVersion` and
got nil for act 1 bit 0. No document mentions them. The test passes now, so
they look like leftovers from an earlier version of the test, which the rapid
library replays as regression cases. Whether to keep them is for the owner.
Tracked in [#14](https://github.com/Roasbeef/pq-bolt-noise/issues/14).