---
title: "Source: the Noise Protocol Framework"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-noise-framework.md]
---

# Source: the Noise Protocol Framework

Trevor Perrin's framework document, reference 3 of the spec. The
[symmetric state](../concepts/bolt8-symmetric-layer.md) rules (`MixHash`,
`MixKey`, `EncryptAndHash`, `Split`) and the choice to send `e` in the clear
follow it, as BOLT 8 and Post Quantum Noise's prose do. Whether it was read
directly is not recorded; see the [raw pointer](../../raw/2026-12-07-noise-framework.md).

KEM names drop their hyphens in the protocol name, and `+` joins a hybrid's
halves as in the Noise ML-KEM draft
([ADR-002](../../adr/002-noise-draft-x1kmlkem.md)). Its hybrid forward secrecy extension is the alternative that
[ADR-001 rejects](../concepts/pqxk-pattern.md).
