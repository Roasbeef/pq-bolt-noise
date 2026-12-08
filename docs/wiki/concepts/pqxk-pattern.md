---
title: The pqXK pattern
type: concept
updated: 2026-12-07
sources: [docs/design.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/raw/2026-12-07-pq-noise-paper.md, machine.go]
---

# The pqXK pattern

A KEM is not a drop-in for Diffie-Hellman. With Diffie-Hellman either side
combines its private key with the other's public key. With a KEM only the
holder of a public key can be encapsulated to, and only the encapsulating
side chooses the secret, so each Diffie-Hellman token becomes a ciphertext
that travels one way. Post Quantum Noise gives the KEM form of every Noise
pattern. For XK it is pqXK, as Figure 2 of the paper gives it (stated in the
[paper notes](../sources/pq-noise-paper.md)):

```text
<- s
...
-> skem, e
<- ekem
-> s
<- skem
```

`skem` is a ciphertext encapsulated to the receiver's static key, `ekem` one
encapsulated to the receiver's ephemeral key, and `e` and `s` are KEM public
keys. BOLT 8's `es` becomes the initiator's `skem` in act one, and `ee`
becomes the responder's `ekem` in act two. BOLT 8's `se` has no direct
replacement, which is why pqXK has a fourth act; see
[initiator authentication](four-acts-and-initiator-authentication.md).

The pattern is the paper's. The wire format is this repository's, and it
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
attack. A hybrid KEM inside pqXK keeps the "either half holds" property for
confidentiality and authentication alike, at no design cost, since pq-sphinx
already provides the hybrids (see [KEM requirements](kem-requirements.md)).
This is an argument in the design documents, not a measurement.
