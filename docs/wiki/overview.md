---
title: Overview
type: overview
updated: 2026-12-21
sources: [README.md, docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, docs/adr/004-mandatory-hybrid-separate-keys.md, docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/README.md, docs/design.md, params.go, machine.go, id.go]
---

# Overview

pq-bolt-noise replaces the three Diffie-Hellman steps of BOLT 8, the
Lightning transport handshake, with KEM operations. BOLT 8 is
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. An attacker who records a handshake
and later solves the discrete logarithm problem reads the whole link. The
fix is a KEM pattern from the Noise ML-KEM draft,
[X1X1psk0+mlkem](concepts/pqxk-pattern.md), in which the responder sends its
static key in act two, framed the way BOLT 8 frames XK and written against
a KEM interface that wraps pq-sphinx's `kem.Scheme`, so that the KEM can be
swapped. A node is reached with its 32-byte [transport
id](concepts/node-keys-and-discovery.md), a tagged hash of its static key,
which is also act one's pre-shared key
([ADR-005](../adr/005-connect-by-node-id.md)). The id is public and
authenticates nobody; it keeps a peer that does not know it from getting
any answer, and the initiator checks act two's key against it. The
repository's own hybrids follow the draft's format with packed P-521
points. Draft 0 of the spec used the draft's `X1Kmlkem`, which needed the
responder's whole static key in advance.

## Where it fits in the stack

The stack is four repositories, each replacing one classical piece of
Lightning with a KEM-based one. pq-sphinx does the onion packet of BOLT 4.
This repository does the transport between two nodes. pq-lightning-channels
does channels, and pq-lightning-gossip does gossip, including the signature
analysis that the node identity depends on. This repository imports
pq-sphinx's `kem` package and does not copy it; see
[the pq-sphinx source page](sources/pq-sphinx-kem-package.md). Its
documents rely on pq-lightning-gossip for the signature analysis and for the
`kem_keys` TLV that announces the transport key, which is how a node's
transport id is linked to its node id.

## What is built

The package `pqnoise` holds the handshake and transport state machine: four
acts, the split into two transport keys, the length-prefixed framing and key
rotation. See the [code map](implementation/code-map.md). The wire format is
a draft in [the spec](../spec/pq-transport.md). The symmetric layer is
[BOLT 8's, byte for byte](concepts/bolt8-symmetric-layer.md), with Noise's
`MixKeyAndHash` added for the pre-shared key. The new part is the [four
acts](concepts/four-acts-and-initiator-authentication.md), whose
[sizes](concepts/act-sizes.md) total 7,360 bytes for the mandatory suite,
against BOLT 8's 166. The responder is authenticated after act four, and
the initiator by its first transport message.

## How far it is checked

The tests, the fuzz targets, the vectors and the ProVerif model are
described on the [testing](implementation/testing.md) and [ProVerif
model](implementation/proverif-model.md) pages; the ProVerif model was
rewritten for the current pattern. The other formal pieces under
`docs/formal/` are a Lean model and a [Goose
workspace](../formal/goose/README.md), both ported to the current pattern,
and an EasyCrypt proof and a [VCVio workspace](../formal/vcvio/README.md),
both still of `X1Kmlkem` and not yet ported; each README says what it
covers. A
joint ProVerif model with one static key shared with pq-sphinx's onion
stays on `X1Kmlkem` on purpose. Nothing about the protocol's security is
proven. The ProVerif models are symbolic and treat every primitive as
ideal. The [security properties](concepts/security-properties.md) page
separates what is argued, what is modelled, what is tested and what is
open. The mandatory suite is `ML-KEM-768+P521packed`, no version byte is
assigned, and the package has had no outside review.

## Where to read next

Start with the [X1X1psk0+mlkem pattern](concepts/pqxk-pattern.md), then
[initiator authentication](concepts/four-acts-and-initiator-authentication.md).
What is undecided is on [open questions](open-questions.md). The handoff in
[next.md](../next.md) says where the tree stands, and
[the index](../index.md) lists every document.
