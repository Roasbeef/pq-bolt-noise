---
title: "Source: Post Quantum Noise"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-pq-noise-paper.md]
---

# Source: Post Quantum Noise

Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe and Florian
Weber, eprint 2022/539. It gives the KEM form of every Noise pattern, and the
form of XK is pqXK. This repository implements it with the first message's
tokens in the order of the [Noise ML-KEM draft](noise-mlkem-draft.md); see
[the pattern](../concepts/pqxk-pattern.md). Pointer and notes: [raw file](../../raw/2026-12-07-pq-noise-paper.md).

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
function for message two. The spec's "Choices the source does not settle"
table lists each. Table 2 gives the stages at which each authentication
property starts to hold, which the
[four acts](../concepts/four-acts-and-initiator-authentication.md) page uses.
