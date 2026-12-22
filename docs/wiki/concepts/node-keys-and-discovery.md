---
title: Node keys and how a node is reached
type: concept
updated: 2026-12-21
sources: [docs/adr/005-connect-by-node-id.md, docs/adr/004-mandatory-hybrid-separate-keys.md, docs/spec/pq-transport.md, docs/design.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, id.go, machine.go]
---

# Node keys and how a node is reached

Today one secp256k1 key is a node's identity, its transport static key, its
onion key and its gossip signing key. A KEM key cannot sign and a signature
key cannot decapsulate, so the design draft splits it: a signature key for
identity and gossip, a KEM key for this transport, and a KEM key for the
onion. The signature key certifies the KEM keys by signing a
`node_announcement` that carries them. The signature analysis is in
pq-lightning-gossip, and is not summarized here.

## Reaching a node: the transport id

A node is reached as

```text
<transport id in hex>@host:port
```

where the transport id is the BIP 340 tagged hash of the node's static
transport public key as encoded on the wire, with the tag
`lightning/transport_id`: `SHA256(tag || tag || s.pub)` with
`tag = SHA256("lightning/transport_id")`. It is 32 bytes, against the 33 of
BOLT 8's public key, and it is all an initiator needs, for announced and
unannounced nodes alike ([ADR-005](../../adr/005-connect-by-node-id.md),
accepted and implemented 2026-12-21). In the code it is `TransportID`, made
by `NewTransportID` in `id.go`, and `NewInitiator` takes it in place of a
static key. `TestTransportID` pins it to the tagged hash computed without the
package's code.

The id is the pre-shared key of act one of the [X1X1psk0+mlkem
pattern](pqxk-pattern.md), and the responder sends its static key in act
two. A peer that does not know the id fails act one and gets no answer, so
BOLT 8's property that a responder never reveals its key to a peer that
does not already know it is kept. The id is not a secret: for a node with a
`node_announcement`, anyone can compute it from the transport key the
announcement carries, and it authenticates nobody. The initiator checks that
the key of act two hashes to the id before it sends act three, and the
responder is authenticated only after act four; see [initiator
authentication](four-acts-and-initiator-authentication.md). The ProVerif
model's `scan.pv` checks, symbolically, that the key of a responder whose id
the attacker does not know never reaches the attacker (see the [ProVerif
model](../implementation/proverif-model.md)).

Draft 0's `X1Kmlkem` encapsulated to the responder's static key in act one,
so the initiator needed the whole key first: 1,250 bytes for the mandatory
suite. The owner had ruled on 2026-12-07 that an announced node's key comes
from gossip, which still holds for learning the key, but a node that was
never announced could be reached only with its key passed out of band. The
design draft's options for that case (the whole key in the URI, a hash and
a fetch in the clear, or a hash and pqXX) are superseded by ADR-005, which
takes the third with a pre-shared key that keeps BOLT 8's property.

## The transport id and the node id

The transport id is not gossip's node id. The owner chose the hash of the
transport key over the hash of the identity keys on 2026-12-21; ADR-005
gives the reasons. The check in act two is one hash of the received key and
no signature scheme takes part in the handshake, so its authentication rests
on the KEM alone. The identity-key id would have kept the id across
transport key changes and named the node everywhere, at the cost of an
identity record and a signature in act two (ADR-005 gives 253, 1,042 or
6,030 extra bytes, from pq-lightning-gossip's figures), of the handshake's
authentication depending on that signature, and of a rule for when a signed
transport key expires.

How a peer's static key maps to its node id is outside the handshake. A
`node_announcement` lists the node's transport key, so once a side has been
authenticated its peer can go from that key to the node id. ADR-005 notes
that an identity-key URI form could later resolve to a transport id through
gossip without a change to the handshake.

Two consequences are open. A transport id names one static key, so a node
that replaces its transport key has a new id, and URIs with the old one stop
working; how long a transport key lives and how peers learn the new id is
not specified. And a watcher who knows an id can test a recorded act one
against it. Both are on the [open questions](../open-questions.md) page.

## One static KEM key or two

Two. The owner ruled on 2026-12-21
([ADR-004](../../adr/004-mandatory-hybrid-separate-keys.md)) that a node's
static transport key and its pq-sphinx onion key are separate key pairs,
announced as two entries of pq-lightning-gossip's `kem_keys` TLV. That costs
a second public key per announcement and removes the need for any
cross-protocol argument. A [joint ProVerif
model](../../formal/proverif/shared-key/README.md) of one shared key found
no cross-protocol attack symbolically. It models draft 0's `X1Kmlkem` and
stays on that pattern on purpose (its README says why), as an analysis of a
configuration this protocol does not use.
