---
title: "Source: Delving Bitcoin 3338"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-delving-3338-base-layer.md]
---

# Source: Delving Bitcoin 3338

The base-layer cryptography proposal that this work follows. The design draft
and ADR-001 cite it for one claim: it is motivated by doubt about secp256k1
against classical attack, so authentication is an immediate concern and not a
future one. That claim is the reason the [X1Kmlkem pattern](../concepts/pqxk-pattern.md)
is chosen over XK with the hybrid forward secrecy extension. Whether the thread
was read here is not recorded, and the claim was not checked against it; see
the [raw pointer](../../raw/2026-12-07-delving-3338-base-layer.md).
