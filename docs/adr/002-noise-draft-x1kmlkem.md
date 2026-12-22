# ADR-002: Follow the Noise ML-KEM draft's X1Kmlkem

Date: 2026-12-21. Status: accepted by the owner, who asked for the
handshake to be aligned with the Noise draft and for today's message flow to
be kept.

## Context

ADR-001 took the KEM form of XK from Post Quantum Noise, where it is called
pqXK. In December 2026 the Noise project published an early draft for
ML-KEM ([source page](../wiki/sources/noise-mlkem-draft.md)) that defines
the same pattern as `X1Kmlkem`, with test vectors and implementations in
several languages. The two agree on every message and token but one: the
paper sends `skem, e` in the first message and the draft sends `e, skem`.
They also differ in the protocol name.

Nothing here is deployed and no version byte is assigned, so following the
draft costs a change of vectors and models, and lets this handshake be
checked against somebody else's.

## Decision

1. Act one is `e, skem`: the initiator's ephemeral public key comes first, on
   the wire and in the handshake hash, and the ciphertext to the responder's
   static key second. The other three acts do not change.
2. The protocol name is `Noise_X1Kmlkem_<kem>_ChaChaPoly_SHA256`, where
   `<kem>` is pq-sphinx's scheme name with its hyphens removed. ML-KEM-768 and
   ML-KEM-1024 thereby get the names the draft gives them. The draft admits no
   other KEM as the first algorithm and forms its hybrids differently, so
   every other name is this repository's own and stays distinct from any the
   draft defines.
3. Everything ADR-001 keeps from BOLT 8 stays: the `lightning` prologue, the
   version byte, SHA-256, HKDF, ChaCha20-Poly1305, the framing and the
   rotation.
4. `draft_test.go` holds the check: a second implementation of the pattern,
   written from the draft's token rules, reproduces two of the draft's
   published vectors and then has to agree with the package for every scheme.

## Consequences

No act changes size. The order of the initiator's randomness follows the
order of the tokens: the ephemeral key seed, then the encapsulation seed.

The authentication and secrecy properties argued in the spec do not depend on
the order of the two fields, since both are hashed before the act one tag is
made. The ProVerif, Lean and EasyCrypt files were changed to the new order and
rerun; their results are the ones they had. The computational analysis in
Post Quantum Noise is of `skem, e`, and nobody has checked it for `e, skem`.

The draft is early and may change. This repository follows it by decision,
not automatically.

## Considered and not done

**X1X1mlkem, in which the responder sends its static key.** It would let a
node be reached knowing only a hash of its key. BOLT 8 is XK, whose initiator
already knows the responder's key, and the owner asked for today's flow. The
responder would also reveal its identity to anyone who connects. It stays a
candidate for the node URI question
([#2](https://github.com/Roasbeef/pq-bolt-noise/issues/2)).

**IKnoss, in which the initiator sends its static key in the first message.**
It saves a round trip, but whoever later obtains the responder's static key
learns who connected, and the first message can be replayed.

**The draft's hybrid format.** The draft puts ML-KEM first, uses x-only NIST
curve points and mixes both raw secrets into the chaining key by
concatenation. pq-sphinx's hybrids put the curve first and combine the
secrets with a PRF. Changing that changes what the EasyCrypt proof may assume,
so it is a separate decision. Until then the hybrid suites here follow the
draft's pattern and not its hybrid encoding.

**X-only P-521 points.** Ruled out by the owner on 2026-12-21: libp521's packed form carries the y parity in one of the seven spare
bits of the same 66 bytes. A suite built that way has a different encoding from
the draft's `MLKEM768+P521`, so it needs a name of its own.

## Addendum, 2026-12-21

The hybrid format left open above is settled by
[ADR-003](003-draft-hybrids-packed-p521.md): the draft's format, with
libp521's packed P-521 points.

## Second addendum, 2026-12-21

The owner has since chosen `X1X1mlkem`, with `psk0`, as the pattern to move to
([ADR-005](005-connect-by-node-id.md)). Until that is implemented, this record
describes the handshake.

## Third addendum, 2026-12-21

ADR-005 is implemented, so this record no longer describes the handshake.
What still holds from it is following the draft's names, token rules and
vectors; the pattern is now the draft's `X1X1psk0+mlkem`.
