---
title: KEM requirements and suites
type: concept
updated: 2026-12-21
sources: [docs/adr/005-connect-by-node-id.md, docs/adr/004-mandatory-hybrid-separate-keys.md, docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/002-noise-draft-x1kmlkem.md, docs/spec/pq-transport.md, docs/design.md, docs/adr/001-pqxk-four-acts.md, params.go, machine.go, draft_test.go]
---

# KEM requirements and suites

The handshake is written against its own `KEM` interface and never names a
scheme or branches on one; AGENTS.md makes that a rule for the root package.
`KEM` is pq-sphinx's `kem.Scheme` with a byte-slice shared secret, and
`FromScheme` adapts any `kem.Scheme`. Any scheme added to `kem.All()` or to
`hybrid.All()` is covered by the handshake tests with no change here, and
`TestHandshakeAllSchemes` runs all sixteen: pq-sphinx's fourteen and the two
draft hybrids.

## What the spec requires of a KEM

It must be IND-CCA secure (for a draft-format hybrid, its ML-KEM half must
be), produce a fixed-length shared secret of at least 32 bytes, and have
fixed-length public keys and ciphertexts, since acts carry no length prefix.
IND-CCA is needed because the static keys answer decapsulation on
ciphertexts chosen by anyone who knows the transport id, which for an
announced node is anyone. Post Quantum Noise's
theorems use IND-CCA for the static KEMs and IND-CCA with a single query
(IND-1CCA) for the ephemeral KEM. One IND-CCA scheme for both satisfies
both. Using one KEM for ephemeral and static keys is a choice of this
repository, not of the paper, which allows three.

## Hybrids

There are two kinds, and both run through the same handshake.

The transport's own, in the package `hybrid`, follow the
[Noise ML-KEM draft](../sources/noise-mlkem-draft.md): ML-KEM first, then
P-521, with public keys, ciphertexts and secrets concatenated, so a secret is
32 + 66 = 98 bytes and goes into `MixKey` whole. P-521 points and the DH
output are libp521's packed 66 bytes, x with the parity of y in the top bit,
where the draft has x alone. That is why the suites are named
`ML-KEM-768+P521packed` and `ML-KEM-1024+P521packed`
([ADR-003](../../adr/003-draft-hybrids-packed-p521.md)). Tested: a test-only
x-only P-521 run through the same `hybrid` code reproduces the draft's two
`X1X1psk0+mlkem` P-521 vectors. A concatenation is not an IND-CCA KEM by
itself: a ciphertext that reuses an honest ML-KEM half with another P-521
half decapsulates to a secret with the same first 32 bytes. The spec argues
that the keys are still protected, because `HKDF` keyed by an unknown 32-byte
prefix behaves as a PRF in the rest; that the P-521 half helps if ML-KEM
breaks is argued, not proven. See [security properties](security-properties.md).

pq-sphinx's hybrids pair a Diffie-Hellman KEM (secp256k1, secp384k1 or P-521)
first with a lattice KEM, through a split-key PRF combiner into 32 bytes. The
argument that they hold if either half does is prose in pq-sphinx's spec, not
a proof. They reach the handshake through `FromScheme` under names of this
repository's own.

## Suites and the protocol name

A suite is a version byte and a KEM (`Params`). The protocol name is
`Noise_X1X1psk0+mlkem_<kem name>_ChaChaPoly_SHA256`, with the name as `KEM.Name`
returns it less its hyphens, so two suites never derive the same keys and a
peer on a different scheme fails the first tag. The mandatory suite is
`ML-KEM-768+P521packed`
([ADR-004](../../adr/004-mandatory-hybrid-separate-keys.md)); no version
byte is reserved; the vectors use version 1 as a placeholder. Whether a
version other than 0 lets a node that speaks both protocols tell them apart
is argued in the spec: a BOLT 8 node fails on the first byte of act one. For
ML-KEM-768 and ML-KEM-1024 the names are those of the [Noise ML-KEM
draft](../sources/noise-mlkem-draft.md), which also uses `+` to join a
hybrid's halves. Names for the other schemes are this repository's own;
`TestProtocolName` checks that they are distinct.

## Failure handling

A KEM may fail explicitly (an invalid curve point) or implicitly, returning an
unrelated secret, as ML-KEM does. The reader aborts on an explicit failure
exactly as it does on a bad tag, with the one error `ErrAuth`, and never
continues with an empty or default secret. After act one the chaining key
depends only on public values (the protocol name, the transport id and act
one), so an initiator that continued in act two with a fixed secret would
accept a tag anyone who knows the id can compute. `TestDecapFailureNotSkipped`
and `TestExplicitRejectionIsAuth` cover this. The two failures differ in
timing, since an explicit failure skips the AEAD; the spec argues this
reveals nothing the sender did not know, and says the argument is not
measured.
