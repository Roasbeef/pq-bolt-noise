---
title: "Source: Post Quantum Noise"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-pq-noise-paper.md, docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md]
---

# Source: Post Quantum Noise

Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe and Florian
Weber, eprint 2022/539. It gives the KEM form of every Noise pattern. The
form of XK is pqXK, which draft 0 of the spec implemented as the [Noise
ML-KEM draft](noise-mlkem-draft.md)'s `X1Kmlkem`. The current
[pattern](../concepts/pqxk-pattern.md) has the tokens of its pqXX with a
pre-shared key added; whether the paper's analysis covers the pre-shared key
was not checked. Pointer and notes: [raw file](../../raw/2026-12-07-pq-noise-paper.md).

## How it was read

On 2026-12-07, from an author's copy dated May 19, 2022, because the eprint
PDF answered with a Cloudflare challenge that was not bypassed. Whether the
copy matches the current eprint revision was not checked. The parts read
closely are the abstract, the introduction, Section 2, the theorem statements
of Section 4.2, Table 2, Section 5 as far as Table 3, and Appendix G up to
Algorithm 17. The proofs and Appendices B to F were not read.

## What it contributed

The pattern is as the design draft recalled it (Figure 2). The paper gave
four corrections to the draft: the ephemeral KEM needs IND-1CCA and not
IND-CPA; the analysis is computational, not symbolic; the reason the draft
gave for encrypting `skem` ciphertexts is not in the paper; and SEEC, which
the draft lacked. See [SEEC](../concepts/seec.md) and
[KEM requirements](../concepts/kem-requirements.md).

The paper's generated pseudocode for pqXK, Algorithm 16, departs from its own
prose in three places and has one internal inconsistency in the receive
function for message two; ADR-001 and ADR-002 record the choices draft 0
made, and the spec carries them over where they still apply. Algorithm 17,
for pqXX, was read but has not been compared with the current pattern line
by line. Table 2 gives, for pqXK, the stages at which each authentication
property starts to hold, which the
[four acts](../concepts/four-acts-and-initiator-authentication.md) page uses
for draft 0; the stages for pqXX were not recorded.
