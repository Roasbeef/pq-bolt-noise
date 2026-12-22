---
title: Four acts and initiator authentication
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/design.md, docs/adr/001-pqxk-four-acts.md, docs/formal/proverif/README.md, machine.go, machine_test.go]
---

# Four acts and initiator authentication

The handshake has four acts. The initiator sends acts one and three, and the
responder sends acts two and four.

| Act | From | Contents |
|---|---|---|
| 1 | initiator | version, ciphertext to the responder's static key, ephemeral public key, tag |
| 2 | responder | version, ciphertext to the initiator's ephemeral key, tag |
| 3 | initiator | version, encrypted static public key, tag |
| 4 | responder | version, encrypted ciphertext to the initiator's static key, tag |

## The responder is authenticated after act two

The tag of act two is under `temp_k2`, which depends on the secret
encapsulated to the responder's static key in act one. Producing it needs the
responder's static private key. This matches stage 2 for responder
authenticity in Post Quantum Noise's Table 2. The initiator must not send
act three before act two verifies. This is stated in the spec.

## The initiator is authenticated one message later than in BOLT 8

A KEM cannot replace BOLT 8's `se` in place. The responder can encapsulate to
the initiator's static key only after act three has delivered that key. So
when the responder has processed act three, it knows the initiator's claimed
key and nothing more: act three is encrypted under keys that an impostor who
ran acts one and three itself also holds. The initiator is authenticated
only when the responder has decrypted something the initiator encrypted
under a key derived from the act four secret. That is the length header of
the initiator's first transport message, normally its `init`. This matches
stage 5 in Table 2.

In the code, `Machine.RemoteStatic` returns `ErrNotAuthenticated` until that
header has been decrypted, and `TestRemoteStaticGate` and
`TestInitiatorImpersonation` test it. The spec requires the responder, until
then, to treat the claimed key as no identity at all and to send nothing but
its `init`.

## What the fourth act costs

Half a round trip before the initiator's first message, and none before the
responder's. The responder may send act four and its own `init` in one
flight; the state machine still has four explicit acts, and the two choices
are the same machine with different flushing. The responder splits the keys
when it sends act four.

## What the responder's first flight does not have

The ProVerif model finds that what the responder sends in act four's flight
is not forward-secret against an attacker who ran the initiator's side under
the honest initiator's claimed key and later obtains that static key. The
query for that is false in the model, as expected, while the same query is
true in a session where the responder has authenticated the initiator. See
the [ProVerif model](../implementation/proverif-model.md). It does not
matter in practice: BOLT 1 requires a node to wait for its peer's `init`
before it sends any other message, so the flight holds the responder's `init`
and nothing else, and the spec now says so (settled 2026-12-21, issue #4). An
`init` carries feature bits, chain hashes and the peer's own address, which a
responder sends to anyone that connects knowing its key.
