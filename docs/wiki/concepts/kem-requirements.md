---
title: KEM requirements and suites
type: concept
updated: 2026-12-21
sources: [docs/adr/002-noise-draft-x1kmlkem.md, docs/spec/pq-transport.md, docs/design.md, docs/adr/001-pqxk-four-acts.md, params.go, machine.go]
---

# KEM requirements and suites

The handshake is written against pq-sphinx's `kem.Scheme` and never names a
scheme or branches on one; AGENTS.md makes that a rule for the root package.
Any scheme added to `kem.All()` is covered by the handshake tests with no
change here, and `TestHandshakeAllSchemes` runs all fourteen.

## What the spec requires of a KEM

It must be IND-CCA secure, produce a 32-byte shared secret, and have
fixed-length public keys and ciphertexts, since acts carry no length prefix.
IND-CCA is needed because the static keys answer decapsulation on
ciphertexts chosen by anyone who can open a connection. Post Quantum Noise's
theorems use IND-CCA for the static KEMs and IND-CCA with a single query
(IND-1CCA) for the ephemeral KEM. The design draft first said IND-CPA would
do for the ephemeral key; that was wrong, and one IND-CCA scheme for both
satisfies both. Using one KEM for ephemeral and static keys is a choice of
this repository, not of the paper, which allows three.

## Hybrids

A pq-sphinx hybrid pairs a Diffie-Hellman KEM (secp256k1, secp384k1 or
P-521) with a lattice KEM through a split-key PRF combiner. The argument that
it holds if either half does is prose in pq-sphinx's spec, not a proof, and
this protocol inherits it. A hybrid in this pattern needs no extra design here
beyond its larger sizes.

## Suites and the protocol name

A suite is a version byte and a KEM (`Params`). The protocol name is
`Noise_X1Kmlkem_<kem name>_ChaChaPoly_SHA256`, with the name as
`kem.Scheme.Name` returns it less its hyphens, so two suites never derive the same keys and a
peer on a different scheme fails the first tag. No suite is mandatory and no
version byte is reserved; the vectors use version 1 as a placeholder. Whether
a version other than 0 lets a node that speaks both protocols tell them apart
is argued in the spec: a BOLT 8 node fails on the first byte of act one. For
ML-KEM-768 and ML-KEM-1024 the names are those of the
[Noise ML-KEM draft](../sources/noise-mlkem-draft.md), which also uses `+` to
join a hybrid's halves. Names for the other schemes are this repository's own;
`TestProtocolName` checks that they are distinct.

## Failure handling

A KEM may fail explicitly (an invalid curve point) or implicitly, returning an
unrelated secret, as ML-KEM does. The reader aborts on an explicit failure
exactly as it does on a bad tag, with the one error `ErrAuth`, and never
continues with an empty or default secret. In act one the chaining key before
decapsulation depends only on public values, so continuing with a fixed
secret would accept a tag anyone can compute. `TestDecapFailureNotSkipped`
and `TestExplicitRejectionIsAuth` cover this. The two failures differ in
timing, since an explicit failure skips the AEAD; the spec argues this
reveals nothing the sender did not know, and says the argument is not
measured.
