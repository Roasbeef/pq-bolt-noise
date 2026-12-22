---
title: Node keys and how a peer's key is learned
type: concept
updated: 2026-12-21
sources: [docs/adr/004-mandatory-hybrid-separate-keys.md, docs/design.md, docs/next.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/shared-key/README.md]
---

# Node keys and how a peer's key is learned

Today one secp256k1 key is a node's identity, its transport static key, its
onion key and its gossip signing key. A KEM key cannot sign and a signature
key cannot decapsulate, so the design draft splits it: a signature key for
identity and gossip, a KEM key for this transport, and a KEM key for the
onion. The signature key certifies the KEM keys by signing a
`node_announcement` that carries them. The signature analysis is in
pq-lightning-gossip, and is not summarized here.

## Learning the responder's static key

XK needs the responder's full public key before act one: 1,250 bytes for
the mandatory suite, against 33 today. The owner ruled on 2026-12-07 that a node
learns a peer's static KEM key from gossip, bootstrapped by the existing
network, and that today's `node_announcement` can carry the key in a TLV, so
this repository needs no mechanism of its own for that case.

The case left open is a node that was never announced and is reached by URI.
The design draft lists three options. The URI carries the whole key; a
binary QR code holds 2,953 bytes, so the mandatory suite's key fits and
Kaiburr-1792 at 2,720 bytes barely does. Or the URI carries a hash of the
key and the key is fetched in the clear first. Or the URI carries a hash and
the handshake is pqXX, where the responder sends its key. The last two give
up a property BOLT 8 has, that a responder never reveals its identity to a
peer that does not already know it. The draft recommends the full key, and
ADR-001 keeps XK only and leaves the URI to the handoff.

Since then the owner has proposed a short form (2026-12-21): the URI carries a
hash that commits to the node's keys, and a local address book maps it to the
full keys, which are checked against the hash before act one. That covers every
node the book already holds. The first connection to an unannounced node is
still open; see [open questions](../open-questions.md).

## One static KEM key or two

Two. The owner ruled on 2026-12-21
([ADR-004](../../adr/004-mandatory-hybrid-separate-keys.md)) that a node's
static transport key and its pq-sphinx onion key are separate key pairs,
announced as two entries of pq-lightning-gossip's `kem_keys` TLV. That costs
a second public key per announcement and removes the need for any
cross-protocol argument. A [joint ProVerif
model](../../formal/proverif/shared-key/README.md) of one shared key found
no cross-protocol attack symbolically; it stays as an analysis of a
configuration this protocol does not use.