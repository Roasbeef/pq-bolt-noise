# ADR-001: pqXK in four acts over pq-sphinx's KEM interface

Date: 2026-12-07. Status: accepted for the draft, amended by ADR-002 and
ADR-003; the owner has not ruled on the remaining choices (issue 5).

## Context

BOLT 8's handshake, `Noise_XK_secp256k1_ChaChaPoly_SHA256`, mixes three
Diffie-Hellman results into its keys. All three rest on the discrete
logarithm problem, both for confidentiality and for authentication of both
ends. The design draft ([design.md](../design.md)) set out to replace them
with KEM operations, keeping everything else from BOLT 8, and to write the
code against an interface so that the KEM can be swapped, as pq-sphinx does
for the onion.

Post Quantum Noise (eprint 2022/539) gives a KEM form of every Noise
pattern. Its pqXK is the counterpart of XK; it was confirmed from the paper
on 2026-12-07 (Figure 2; notes in
[the source pointer](../raw/2026-12-07-pq-noise-paper.md)). A KEM cannot
replace XK's `se` in place, because the responder can encapsulate to the
initiator's static key only after act three has delivered it, so pqXK has
four messages and the initiator is authenticated one message later than in
XK.

The paper's prose and its generated pseudocode for pqXK (Algorithm 16)
disagree on whether `e` is encrypted, and the pseudocode merges the static
key and the payload of message three into one AEAD call and takes the
session keys straight from the last secret. A wire format has to pick.

## Decision

1. The pattern is pqXK, framed as BOLT 8 frames XK: a version byte at the
   start of every act and an AEAD tag at the end of every act, with the
   Noise rules for `MixHash`, `MixKey`, `EncryptAndHash` and `Split`
   applied token by token. `e` is sent in the clear, `ekem` in the clear,
   `skem` in the clear in act one (no key exists yet) and encrypted in act
   four, and `s` encrypted. The spec's section "Choices the source does not
   settle" lists each point where this departs from Algorithm 16.
2. Four explicit acts in the state machine. The responder splits the keys
   when it sends act four and may send its first transport message in the
   same flight. It treats the initiator as authenticated only once it has
   decrypted the initiator's first transport message.
3. The handshake package depends on `kem.Scheme` from pq-sphinx, imported,
   not copied, and never names a scheme or branches on one. One KEM serves
   for the ephemeral and the static keys.
4. Everything symmetric is BOLT 8's, byte for byte: prologue `lightning`,
   HKDF-SHA256, SHA-256, ChaCha20-Poly1305 with BOLT 8's nonce encoding,
   the length-prefixed framing and the key rotation every 1000 nonces. The
   transport code is tested against BOLT 8's own message encryption
   vectors.
5. The protocol name carries the KEM's name, so each suite derives its own
   keys.

## Consequences

The act sizes are `1+C+P+16`, `1+C+16`, `1+P+32` and `1+C+32` bytes; 5,732
bytes in total for ML-KEM-768 against BOLT 8's 166 (`make sizes`).

The initiator's `init` is the message that authenticates it, so a responder
must hold back anything peer-specific until it has read it. What the
responder sends before that point is not forward-secret against an attacker
that impersonated the initiator and later learns the initiator's static
key; the ProVerif model shows this, and the spec limits the first flight
accordingly.

The four-act machine costs half a round trip over BOLT 8 before the
initiator's first message, and none before the responder's.

A second consumer of pq-sphinx's `kem` package now exists. If a third
appears, `kem` should move to its own module, as the design draft said.

Any new KEM added to `kem.All()` is covered by the handshake tests with no
change here.

## Addendum, 2026-12-21

Act one's two fields have since been swapped, to `e, skem`, and the protocol
name changed, to follow the Noise project's ML-KEM draft, which calls this
pattern X1Kmlkem. See [ADR-002](002-noise-draft-x1kmlkem.md). The rest of this
record stands, except that
[ADR-003](003-draft-hybrids-packed-p521.md) later the same day replaced
`kem.Scheme` with the package's own `KEM` interface.

## Considered and not done

**XK with the hybrid forward secrecy extension.** Keep BOLT 8's XK over
secp256k1 and add one ephemeral KEM exchange (`e1`, `ekem1`). It stays at
three acts and changes little on the wire. It makes confidentiality
post-quantum but leaves the authentication of both ends on secp256k1 alone.
The base-layer proposal this work follows (Delving Bitcoin thread 3338) is
motivated by doubt about secp256k1 against classical attack, which makes
authentication an immediate concern. A hybrid KEM inside pqXK gets the
same "either half holds" property for confidentiality and authentication
alike, at no design cost, since pq-sphinx already provides the hybrids.

**Act four merged into the responder's first message.** The paper's
pseudocode does this. Keeping act four as its own unit with its own tag
keeps one rule for every act and a state machine that BOLT 8
implementations already have the shape of; the responder can still send
both in one flight. Act four is the same length as the paper's fourth
message with an empty payload, and the responder's first message then
travels in BOLT 8's own framing.

**pqXX or a hash of the responder's key in the node URI.** Both would
shorten the URI. Both give up a property BOLT 8 has, that a responder never
reveals its identity to a peer that does not already know it. Left open in
the handoff; this ADR keeps XK.

**Different KEMs for the ephemeral and static keys.** The paper allows it.
One KEM keeps the implementation and the audit smaller, and an IND-CCA KEM
satisfies the ephemeral key's IND-1CCA requirement.

**Mandatory SEEC.** The paper uses SEEC for all randomness. It is local and
invisible on the wire, so the spec recommends it and the package offers a
reader; it does not require it.

## Second addendum, 2026-12-21

[ADR-005](005-connect-by-node-id.md) reverses the choice against pqXX above,
with a pre-shared key made from the node id to keep the responder from
answering a peer that does not know it. It is not implemented yet.

## Third addendum, 2026-12-21

ADR-005 is implemented. The pattern is now `X1X1psk0+mlkem`, and the
pre-shared key is the hash of the responder's transport key. The choices
above about the symmetric layer, the KEM interface, one KEM for every role
and SEEC still hold.
