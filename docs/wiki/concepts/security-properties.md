---
title: Security properties
type: concept
updated: 2026-12-07
sources: [docs/spec/pq-transport.md, docs/formal/proverif/README.md, docs/next.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md]
---

# Security properties

Nothing about this protocol's security is proven. This page separates what
exists from what does not.

## Argued

The source pattern has a computational analysis. Post Quantum Noise proves
its patterns in a modified fACCE model, assuming IND-CCA KEMs, a
pseudorandom hash object, a secure AEAD and a SEEC scheme. This repository's
wire format departs from the paper's generated pseudocode in the ways the
spec lists, and nobody has checked that the proof carries over. The paper
notes read here do not include its proofs. The hybrid KEMs' "either half
holds" property is prose in pq-sphinx's spec. SEEC's construction here is
argued in a code comment. The timing argument for explicit decapsulation
failures is prose and not measured.

## Checked in a symbolic model

ProVerif 2.05, on 2026-12-07, with ideal primitives. Against an attacker who
controls the network and can run either role under keys of its own, the model
reports true for responder authentication after act two, initiator
authentication when the responder reads the first transport message,
secrecy of a message each way between the two honest keys, forward secrecy of
those messages after both static keys are given to the attacker (for the
responder's message only in a session where it authenticated the initiator),
and identity hiding of the initiator as an equivalence. It also reports, as
expected, that the responder's first flight is not forward-secret against an
impostor. Four broken variants fail the matching properties. See the
[ProVerif model](../implementation/proverif-model.md). A result there says
nothing about a quantum attacker, about ML-KEM, or about the Go code.

## Tested

`make check` on 2026-12-07 passes, with coverage at 99.7% of statements. The
tests, fuzz targets and vectors are on the [testing](../implementation/testing.md)
page. They check the code against this repository's reading of the spec and
against BOLT 8's transport vectors; the handshake vectors are self-generated.

## Not checked

No independent implementation has consumed the vectors. Nothing about timing:
the KEM code is pq-sphinx's, with no constant-time audit, and secrets are not
zeroized. There is no `net.Conn` wrapper, listener, or interoperation with
lnd. Model gaps: one message each way, no mid-session compromise, no
randomness compromise, and no shared key with the onion protocol.
Denial of service is a stated concern: act one is `1 + C + P + 16` bytes and
costs one decapsulation before anything is authenticated, and no cheaper
first act or cookie is specified.
