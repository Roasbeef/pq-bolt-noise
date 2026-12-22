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

Since then the owner has set another direction (2026-12-21). A URI is
`node_id@host:port`, and the node id is the one pq-lightning-gossip defines:

    node_id = H_tag("lightning/node_id", identity_record)

where the record holds the node's P-521 and SHRINCS signing keys. The id is a
hash, so it is a name to look up and check, not a key to connect with.

Only the KEM key makes this necessary. The identity record with both signing
keys is 119 bytes (computed in pq-lightning-gossip), small enough to put in a
URI as it is. But act one encapsulates to the transport key, 1,250 bytes for
the mandatory suite, so carrying the signing keys would not remove the lookup.

Each
implementation keeps a local address book from node id to the identity record
and the signed KEM keys. Gossip fills it for announced nodes, and a user can
add an entry by hand. Before act one the initiator:

1. looks up the node id and takes the identity record and the signed message
   that carries the transport key;
2. checks that the record hashes to the node id in the URI;
3. checks the signature on the KEM keys under the record's signing keys;
4. runs the handshake to that transport key.

Act two then authenticates the responder as the holder of that key, so the
chain runs from the URI to the peer. The hash is never sent, and no message of
the handshake changes. Checks 2 and 3 have to come first: act one is encrypted
to the transport key, so a check during the handshake would come after the
initiator had already used the wrong key. This is argued, not modeled.

This covers every node the book already holds. The first connection to an
unannounced node is still open; see [open questions](../open-questions.md).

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