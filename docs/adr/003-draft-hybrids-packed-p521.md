# ADR-003: The draft's hybrid format, with packed P-521 points

Date: 2026-12-21. Status: accepted by the owner, who asked for the transport
hybrids to move to the Noise ML-KEM draft's format on libp521, ruled out
x-only points, and chose a KEM interface local to this repository over
widening pq-sphinx's.

## Context

ADR-002 left the hybrid format open. pq-sphinx's hybrids put the curve first
and combine the two secrets with a split-key PRF over both ciphertexts into
32 bytes, which the onion needs, since a hop derives its keys from one 32-byte
secret. The Noise ML-KEM draft ([source page](../wiki/sources/noise-mlkem-draft.md))
puts ML-KEM first and concatenates public keys, ciphertexts and secrets, so
that the whole secret goes into `MixKey`. Its P-384 and P-521 are x-only, per
RFC 6090: public keys are the bare x coordinate and so is the DH output.

libp521 packs a P-521 point into 66 bytes: x in the low 521 bits and the
parity of y in the top bit. x alone also takes 66 bytes, so the parity costs
nothing on the wire.

A draft hybrid's secret is 98 bytes for ML-KEM plus P-521. pq-sphinx's
`kem.Scheme` returns a `[32]byte`.

## Decision

1. The handshake takes its own Go interface, `KEM`: `kem.Scheme` with a
   byte-slice shared secret. `FromScheme` adapts any `kem.Scheme`, and
   `NewParams` takes a `KEM`. pq-sphinx does not change.
2. The package `hybrid` builds the draft's hybrids over pq-sphinx's ML-KEM and
   a small `DH` interface: ML-KEM first, then the DH half; public key,
   ciphertext and secret each the concatenation of the halves. An invalid DH
   point in a ciphertext is an explicit decapsulation failure
   (`kem.ErrCiphertext`), which the handshake reports as a failed tag.
3. The DH half is P-521 through libp521 (`PrivateKey.ECDH`, added for this),
   with points and the DH output in libp521's packed form, not x-only. Since
   those bytes differ from the draft's `P521`, the suites are named
   `MLKEM768+P521packed` and `MLKEM1024+P521packed`.
4. pq-sphinx's hybrids still work through `FromScheme` under their own names.
   Which suite is mandatory stays open.

## Consequences

The secret depends on the whole shared point, so negating a public key in
transit changes it; with x only it would not. Nothing here relies on that,
and no attack on the x-only form is known that this prevents in this
protocol. It costs nothing, which is why the owner chose it.

The suites do not interoperate with the draft's `MLKEM768+P521`. The layout
is checked anyway: a test-only x-only P-521, which is the packed form with the
parity bit cleared, runs the `hybrid` package through the draft's two
X1Kmlkem P-521 vectors, and both are reproduced in full (`draft_test.go`).

Concatenation is not an IND-CCA KEM on its own: a decapsulation query may
reuse the challenge's ML-KEM half with another DH half, and the answer shares
the challenge's first 32 bytes. The handshake never reveals a secret, only
keys derived through HKDF, so an argument has to go through HKDF instead.
The EasyCrypt key-secrecy proof was reworked for this
([README](../formal/easycrypt/README.md)).

The handshake now depends on libp521, which is experimental, and whose ECDH
functions have no Goose proofs of their bodies.

The Lean model needed no change beyond naming the combiner: its hybrid takes
the combiner as a parameter, and concatenation is one.

## Considered and not done

**Widen `kem.Scheme` to byte-slice secrets.** It would put the draft's hybrid
in pq-sphinx next to the others, but changes pq-sphinx's public API and the
onion would have to check or hash down every secret. The owner chose the
local interface.

**Hash the two secrets down to 32 bytes.** No interface change, but the bytes
would no longer follow the draft's construction, so the draft's vectors could
not check it.

**x-only P-521, as the draft has it.** Ruled out by the owner on 2026-12-21:
the packed form is the same size and libp521 already provides it.

## Addendum, 2026-12-21

The mandatory suite left open in point 4 is settled by
[ADR-004](004-mandatory-hybrid-separate-keys.md): `ML-KEM-768+P521packed`.
