---
title: "Source: Hybrid post-quantum Noise"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-21-confer-hybrid-noise.md]
---

# Source: Hybrid post-quantum Noise

A blog post of 13 December 2026 by Moxie Marlinspike on using the
[Noise ML-KEM draft](noise-mlkem-draft.md) in hybrid form. Pointer:
[raw file](../../raw/2026-12-21-confer-hybrid-noise.md).

It argues that every step of the handshake, authentication included, should
rest on both ML-KEM and a curve, and points to implementations in several
languages. That is the position [ADR-001](../../adr/001-pqxk-four-acts.md)
took when it rejected keeping XK and adding one ephemeral KEM exchange. The
post is an argument, not an analysis, and nothing here relies on it as
evidence.
