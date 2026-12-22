---
title: The X1X1psk0+mlkem pattern
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, docs/adr/002-noise-draft-x1kmlkem.md, docs/adr/001-pqxk-four-acts.md, docs/raw/2026-12-21-noise-mlkem-draft-psk.md, docs/raw/2026-12-07-pq-noise-paper.md, machine.go, id.go]
---

# The X1X1psk0+mlkem pattern

A KEM is not a drop-in for Diffie-Hellman. With Diffie-Hellman either side
combines its private key with the other's public key. With a KEM only the
holder of a public key can be encapsulated to, and only the encapsulating
side chooses the secret, so each Diffie-Hellman token becomes a ciphertext
that travels one way. Post Quantum Noise gives the KEM form of every Noise
pattern, and the [Noise ML-KEM draft](../sources/noise-mlkem-draft.md) defines
them within the Noise framework. This repository uses the draft's
`X1X1mlkem` with the `psk0` modifier
([ADR-005](../../adr/005-connect-by-node-id.md)):

```text
-> psk, r, e
<- ekem, s
-> skem, s
<- skem
```

`skem` is a ciphertext encapsulated to the receiver's static key, `ekem` one
encapsulated to the receiver's ephemeral key, and `e` and `s` are KEM public
keys. The pattern has no pre-message: the initiator starts with nothing but
the responder's 32-byte [transport id](node-keys-and-discovery.md), the BIP
340 tagged hash (tag `lightning/transport_id`) of the responder's static
public key, and that id is the pre-shared key. `r` is the 16-byte random
nonce that the draft's modifier adds after every `psk`, so that act one's key
differs in every connection; how the draft processes it is on the [source
page for the pre-shared key](../sources/noise-mlkem-draft-psk.md). In the code
`NewInitiator` takes the id, `NewResponder` computes its own with
`NewTransportID`, and `mixPSK` processes `psk, r` on both sides.

The responder sends its static key in act two, encrypted under a key from
the ephemeral exchange, and the initiator answers with `skem` to that key and
its own static key in act three. BOLT 8's `es` therefore has no place in act
one any more. The initiator's `skem` in act three and the responder's in act
four do the work of BOLT 8's `es` and `se`; see [initiator
authentication](four-acts-and-initiator-authentication.md) for who is
authenticated when.

## What the pre-shared key does and does not do

The transport id is public: anyone can hash a static key taken from a
`node_announcement`. So the pre-shared key authenticates nobody. It does two
things, both stated in the spec. A peer that does not know the id fails act
one's tag, and the responder sends it nothing, so a scan of the network
learns no static key, as with BOLT 8. And the initiator checks that the
static key of act two hashes to the id before it sends act three, which
carries its own static key. `RecvActTwo` returns `ErrTransportID` when the
check fails, and `TestImpostorOwnKey` tests it. Without the check an
attacker who knows the id answers act one with a key of its own and reads
the initiator's static key in act three; the ProVerif variant without the
check finds exactly that (see the [ProVerif
model](../implementation/proverif-model.md)).

The id also gives a passive watcher something BOLT 8 does not: whoever
knows an id can test a recorded act one against it, since act one's key
comes from the id and from `r`, which is sent in the clear. That weakness is
on the [open questions](../open-questions.md) page.

## Relation to the paper

The tokens are those of the [paper](../sources/pq-noise-paper.md)'s pqXX
(its Figure 2) with the pre-shared key added. The paper's analysis covers
pqXX; whether it carries over to a pre-shared key, and to a public one, was
not checked, and the draft carries no proof. The paper's pseudocode for pqXX
(Algorithm 17) has not been compared with this pattern line by line. Draft
0's departures from the paper's pqXK pseudocode, recorded in ADR-001 and
ADR-002, carry over where they still apply: `e` is sent in the clear and
hashed, a static key and the empty payload after it are two AEAD calls, and
the last act ends with a tag followed by the split.

## X1Kmlkem, the pattern of draft 0

Draft 0 of the spec (2026-12-07) used the draft's `X1Kmlkem`, the KEM form
of XK, which the paper calls pqXK:

```text
<- s
...
-> e, skem
<- ekem
-> s
<- skem
```

Act one encapsulated to the responder's static key, so the initiator needed
all 1,250 bytes of that key before it connected, and a node URI cannot carry
it. For an announced node gossip supplies the key, but a node that was never
announced could only be reached with the key passed out of band. ADR-005
records why the owner left it: with the transport id as a pre-shared key a
URI carries 32 bytes and a scan still gets no answer. The cost, for the
mandatory suite, is 1,298 more bytes per handshake, the responder being
authenticated after act four instead of act two, and the watcher test
above. In exchange act one no longer costs the responder a decapsulation.

## Why not XK with the hybrid forward secrecy extension

That alternative keeps BOLT 8's three acts over secp256k1 and adds one
ephemeral KEM exchange. ADR-001 rejects it because it leaves the
authentication of both ends on secp256k1 alone, and the [base-layer
proposal](../sources/delving-3338-base-layer.md) this work follows is
motivated by doubt about secp256k1 against classical attack. A hybrid KEM in
this pattern is meant to keep the "either half holds" property for
confidentiality and authentication alike (see [KEM
requirements](kem-requirements.md)). This is an argument in the design
documents, not a measurement.
