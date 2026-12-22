---
title: Four acts and initiator authentication
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, docs/formal/proverif/README.md, docs/raw/2026-12-07-pq-noise-paper.md, machine.go, machine_test.go]
---

# Four acts and initiator authentication

The handshake has four acts of the [X1X1psk0+mlkem
pattern](pqxk-pattern.md). The initiator sends acts one and three, and the
responder sends acts two and four.

| Act | From | Tokens | Contents |
|---|---|---|---|
| 1 | initiator | `psk, r, e` | version, nonce `r`, ephemeral public key, tag |
| 2 | responder | `ekem, s` | version, ciphertext to the initiator's ephemeral key, encrypted static public key, tag |
| 3 | initiator | `skem, s` | version, encrypted ciphertext to the responder's static key, encrypted static public key, tag |
| 4 | responder | `skem` | version, encrypted ciphertext to the initiator's static key, tag |

## Act one shows only that the initiator knew the id

Act one's tag is under a key derived from the responder's transport id and
the nonce `r`. A verified tag shows the responder that the initiator knew
the id and nothing about who the initiator is; the id is public for an
announced node. A peer that fails it gets nothing back. Checking it costs
the responder two `HKDF` calls, hashes and one AEAD check, and no
decapsulation, where act one of draft 0's `X1Kmlkem` began with one. This is
stated in the spec; `TestWrongTransportID` tests that a wrong id fails act
one and leaves the responder nothing to send.

## The responder is authenticated after act four

Act two authenticates nobody. Its static key is encrypted under a key from
the ephemeral exchange alone, so anyone who has seen the responder's public
key can send act two with it. The initiator checks that the key hashes to
the transport id it dialed (`ErrTransportID` otherwise) and must do so
before act three, since act three carries its own static key. A key that
matches is the one the URI names, but the peer has not yet shown it holds
the private half.

Act three is encrypted, from its second field on, under `temp_k3`, which
includes the secret the initiator encapsulated to that key. Act four is
sent under keys that include it as well, so producing act four needs the
responder's static private key. An initiator that has processed act four
has authenticated the responder. In the code `RemoteStatic` returns
`ErrNotAuthenticated` to the initiator until `RecvActFour` succeeds,
although it holds the key from act two. `TestImpostorVictimKey` has an
impostor send act two with the real responder's key: the initiator accepts
act two, as it must, and the impostor can neither read act three's static
key nor build an act four the initiator accepts.

In draft 0 the responder was authenticated after act two, because act one
encapsulated to its static key. The paper's Table 2 puts responder
authenticity for pqXK at stage 2; the stages for pqXX were not recorded when
the paper was read.

## The initiator is authenticated one message later than in BOLT 8

A KEM cannot replace BOLT 8's `se` in place. The responder can encapsulate to
the initiator's static key only after act three has delivered that key. So
when the responder has processed act three, it knows the initiator's claimed
key and nothing more: anyone who has seen the responder's static key can
encapsulate to it and claim any static key. The initiator is authenticated
only when the responder has decrypted something the initiator encrypted
under a key derived from the act four secret. That is the length header of
the initiator's first transport message, normally its `init`, the same point
as in draft 0. For pqXK the paper's Table 2 puts this at stage 5, the first
message after the four handshake messages.

In the code, `Machine.RemoteStatic` returns `ErrNotAuthenticated` to the
responder until that header has been decrypted, and `TestRemoteStaticGate`
and `TestInitiatorImpersonation` test it. The spec requires the responder,
until then, to treat the claimed key as no identity at all and to send
nothing but its `init`.

## What the fourth act costs

Half a round trip before the initiator's first message, and none before the
responder's. The responder may send act four and its own `init` in one
flight; the state machine still has four explicit acts, and the two choices
are the same machine with different flushing. The responder splits the keys
when it sends act four. Between act two and act four the initiator sends
nothing but act three, which only the holder of the key it checked can
read.

## What the responder's first flight does not have

The ProVerif model finds that what the responder sends in act four's flight
is not forward-secret against an attacker who ran the initiator's side under
the honest initiator's claimed key and later obtains that static key. The
query for that is false in the model, as expected, while the same query is
true in a session where the responder has authenticated the initiator. See
the [ProVerif model](../implementation/proverif-model.md). It does not
matter in practice: BOLT 1 requires a node to wait for its peer's `init`
before it sends any other message, so the flight holds the responder's `init`
and nothing else, and the spec says so (settled 2026-12-21, issue #4). An
`init` carries feature bits, chain hashes and the peer's own address, which a
responder sends to anyone that connects knowing its transport id.
