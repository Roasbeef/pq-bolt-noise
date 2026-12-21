---
title: The X1Kmlkem pattern
type: concept
updated: 2026-12-21
sources: [docs/adr/002-noise-draft-x1kmlkem.md, docs/design.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/raw/2026-12-07-pq-noise-paper.md, machine.go]
---

# The X1Kmlkem pattern

A KEM is not a drop-in for Diffie-Hellman. With Diffie-Hellman either side
combines its private key with the other's public key. With a KEM only the
holder of a public key can be encapsulated to, and only the encapsulating
side chooses the secret, so each Diffie-Hellman token becomes a ciphertext
that travels one way. Post Quantum Noise gives the KEM form of every Noise
pattern, and the [Noise ML-KEM draft](../sources/noise-mlkem-draft.md) defines
them within the Noise framework. For XK the draft's name is X1Kmlkem:

```text
<- s
...
-> e, skem
<- ekem
-> s
<- skem
```

`skem` is a ciphertext encapsulated to the receiver's static key, `ekem` one
encapsulated to the receiver's ephemeral key, and `e` and `s` are KEM public
keys. BOLT 8's `es` becomes the initiator's `skem` in act one, and `ee`
becomes the responder's `ekem` in act two. BOLT 8's `se` has no direct
replacement, which is why there is a fourth act; see
[initiator authentication](four-acts-and-initiator-authentication.md).

The [paper](../sources/pq-noise-paper.md) calls the pattern pqXK (its Figure 2)
and sends `skem, e` in the first message. This repository did the same until
2026-12-21, when [ADR-002](../../adr/002-noise-draft-x1kmlkem.md) moved it to
the draft's order and name. Both fields are hashed before act one's tag in
either order, and the ProVerif, Lean and EasyCrypt results are the same for
both.

The wire format is this repository's, and it
differs from the paper's generated pseudocode (Algorithm 16) in several
places, each recorded in the spec's "Choices the source does not settle"
table and in ADR-001. The three that matter most: `e` is sent in the clear,
act three uses two AEAD calls (one for `s`, one for the empty payload), and
act four ends with a tag under `temp_k3` followed by the split. The reasons
are that the paper's prose, Noise and BOLT 8 agree with each other and
disagree with the pseudocode.

## Why not XK with the hybrid forward secrecy extension

That alternative keeps BOLT 8's three acts over secp256k1 and adds one
ephemeral KEM exchange. ADR-001 rejects it because it leaves the
authentication of both ends on secp256k1 alone, and the [base-layer proposal](../sources/delving-3338-base-layer.md)
this work follows is motivated by doubt about secp256k1 against classical
attack. A hybrid KEM in this pattern keeps the "either half holds" property for
confidentiality and authentication alike, at no design cost, since pq-sphinx
already provides the hybrids (see [KEM requirements](kem-requirements.md)).
This is an argument in the design documents, not a measurement.
