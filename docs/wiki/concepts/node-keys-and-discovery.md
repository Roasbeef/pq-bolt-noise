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

The owner has since chosen the third option, with a change that keeps the
property ([ADR-005](../../adr/005-connect-by-node-id.md), 2026-12-21, not
implemented). A URI is `node_id@host:port`. The handshake becomes the Noise
draft's `X1X1mlkem`, in which the responder sends its static key in act two,
with `psk0` set to the node id. A peer that does not know the id fails the tag
of act one and gets no answer.

The id is a public value, so the pre-shared key authenticates nobody. The
initiator has to check the key it receives against the id before act three,
which carries its own static key. How depends on what the id hashes, which is
open:

| The id is the hash of | The initiator checks | A new transport key |
|---|---|---|
| The transport key | That the received key hashes to the id | Changes the id |
| The identity keys, as in gossip | That the identity record hashes to the id, and that its keys signed the received key | Keeps the id |

Act four's tag then shows that the peer holds the private key. Only the KEM
key makes any of this necessary: the identity record is 119 bytes (computed in
pq-lightning-gossip) and would fit in a URI, but act one of `X1Kmlkem`
encapsulates to the transport key, which would not.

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