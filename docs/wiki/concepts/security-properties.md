---
title: Security properties
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, docs/formal/lean/README.md, docs/formal/easycrypt/README.md, docs/formal/goose/README.md, docs/formal/vcvio/README.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md]
---

# Security properties

Nothing about this protocol's security is proven. This page separates what
exists from what does not.

## Argued

The pattern has the tokens of Post Quantum Noise's pqXX with a pre-shared
key added. The paper proves its patterns in a modified fACCE model, assuming
IND-CCA KEMs, a pseudorandom hash object, a secure AEAD and a SEEC scheme.
Nobody has checked whether that analysis covers a pre-shared key, a public
one such as the transport id, or this repository's framing, and the paper
notes read here do not include its proofs. The Noise ML-KEM draft has no
proof. That the transport id keeps a scan from reaching the static key, and
that the check of act two's key against it keeps the initiator's static key
from an impostor, is argued in the spec and ADR-005 and checked symbolically
below. pq-sphinx's hybrids' "either half holds" property is prose in
pq-sphinx's spec, and so is the P-521 half's contribution in the
draft-format hybrids. SEEC's construction here is argued in a code comment.
The timing argument for explicit decapsulation failures is prose and not
measured.

## Checked in a symbolic model

The [ProVerif model](../implementation/proverif-model.md) was rewritten for
`X1X1psk0+mlkem` on 2026-12-21, for ProVerif 2.05, with ideal primitives;
the results below are those its README and expected files record, and were
not rerun for this page. Against an attacker who controls the network, can
run either role under keys of its own, and knows the honest responder's
static key and transport id, the model reports true for responder
authentication after act four, initiator authentication when the responder
reads the first transport message, secrecy of a message each way between
the two honest keys, forward secrecy of those messages after both static
keys are given to the attacker (for the responder's message only in a
session where it authenticated the initiator), identity hiding of the
initiator as an equivalence, and, as secrecy, that the attacker never learns
the key of an initiator whose key is not published. Against an attacker that
does not know the transport id, the responder's static key stays secret and
the responder answers only acts one that an initiator holding the id made.

It also reports, as expected, that act two alone does not authenticate the
responder, and that the responder's first flight is not forward-secret
against an impostor. Six broken variants fail the matching properties:
without the check of act two's key against the id, responder authentication
fails and the initiator's key reaches the attacker; without the pre-shared
key, an unannounced responder's key reaches the attacker. A result there
says nothing about a quantum attacker, about ML-KEM, or about the Go code,
and the model does not ask whether a watcher who knows an id can recognize
it in act one.

A second, [joint ProVerif model](../../formal/proverif/shared-key/README.md)
gives each node one key for both the handshake and pq-sphinx's onion. It
models draft 0's `X1Kmlkem` and stays on that pattern on purpose, as its
README explains, so its results say nothing about the current pattern. The
protocol keeps the two keys separate
([ADR-004](../../adr/004-mandatory-hybrid-separate-keys.md)), so that is not
the deployed configuration either way.

## Other machine-checked work

The [Lean model](../../formal/lean/README.md) and the [Goose
workspace](../../formal/goose/README.md) are ported to `X1X1psk0+mlkem`.
Both are functional statements over abstract primitives, not security
properties: Lean shows the acts agree and refuse altered input, and a key
whose id differs, and Goose proves some of the Go function bodies. The
[EasyCrypt proof](../../formal/easycrypt/README.md) is ported too. For one
session on each side and a classical adversary, it bounds the initiator's
key secrecy at acceptance by the IND-CCA security of the ML-KEM half, two
HKDF assumptions (one of them, Dual, new with this pattern, since act
three's salt is a chaining key the adversary can compute) and
second-preimage resistance of the transport id. It does not apply as stated
to the mandatory P-521 hybrid, and reaches ML-KEM alone only through an
argued instance; its README says which lemma applies to which suite. The
[VCVio
workspace](../../formal/vcvio/README.md) restates three of its game steps in
Lean and takes the rest as hypotheses. Each README says what it covers.

As a limit of any such analysis and not a rule of the spec: because the
responder may send transport messages with act four, a key
indistinguishability statement stops at the initiator's acceptance; a full
proof has to be a channel-security statement.

## Tested

`make check` on 2026-12-21 passes, with coverage at 99.7% of the handshake
package's statements. The tests, fuzz targets and vectors are on the
[testing](../implementation/testing.md) page. They check the code against
this repository's reading of the spec, against four of the Noise ML-KEM
draft's `X1X1psk0+mlkem` vectors, and against BOLT 8's transport vectors;
the handshake vectors in `testdata/vectors.json` are self-generated.

## Not checked

No independent implementation has consumed the vectors. Nothing about
timing: the KEM code is pq-sphinx's, with no constant-time audit, and secrets
are not zeroized. There is no `net.Conn` wrapper, listener, or
interoperation with lnd. Model gaps: one message each way, no mid-session
compromise, no randomness compromise, no guessing of public ids. A watcher
who knows a transport id can test a recorded act one against it, which BOLT
8 does not allow; see [open questions](../open-questions.md). Denial of
service is a stated concern: act one costs the responder no decapsulation,
but a peer that knows the id makes it encapsulate and send act two before
anything is authenticated, and no cookie is specified.
