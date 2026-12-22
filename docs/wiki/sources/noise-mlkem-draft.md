---
title: "Source: the Noise ML-KEM draft"
type: source
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, docs/raw/2026-12-21-noise-mlkem-draft.md, docs/adr/002-noise-draft-x1kmlkem.md, draft_test.go, testdata/noise-mlkem-draft.json]
---

# Source: the Noise ML-KEM draft

The Noise project's own draft for ML-KEM, an update to the
[Noise framework](noise-framework.md), read at commit `10c739fd`. It is an
early draft and carries no security proof. Pointer:
[raw file](../../raw/2026-12-21-noise-mlkem-draft.md).

## What it contributed

It defines [X1Kmlkem](../concepts/pqxk-pattern.md), the KEM form of XK, with
`e` before `skem` in the first message where Post Quantum Noise has them the
other way round. [ADR-002](../../adr/002-noise-draft-x1kmlkem.md) follows it
in that order and in the protocol name.

It also publishes vectors. None has exactly this repository's cipher, hash
and empty payloads, so `draft_test.go` reproduces four of them with a second
implementation and then compares that implementation with the package; see
[testing](../implementation/testing.md).

## Where this repository differs

The draft allows only ML-KEM-768 and ML-KEM-1024 as the first algorithm, and
its hybrids concatenate ML-KEM first with an x-only curve point. This
repository's `hybrid` package builds its hybrids the same way, but with
libp521's packed P-521 points, which keep the parity of y in the same 66
bytes, so they are named `P521packed` and do not interoperate with the
draft's `P521` ([ADR-003](../../adr/003-draft-hybrids-packed-p521.md)). The
draft's two X1Kmlkem P-521 vectors are reproduced through that code with the
parity bit cleared. The other [suites](../concepts/kem-requirements.md) here,
the pq-sphinx hybrids included, use the draft's pattern with this
repository's own names. The
version byte, the act framing and the transport framing are BOLT 8's and are
outside the draft. [The blog post](confer-hybrid-noise.md) argues for the
hybrid form.
