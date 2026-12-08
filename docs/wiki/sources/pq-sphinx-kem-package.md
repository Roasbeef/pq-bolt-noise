---
title: "Source: pq-sphinx and its kem package"
type: source
updated: 2026-12-07
sources: [docs/raw/2026-12-07-pq-sphinx-kem-package.md, docs/next.md]
---

# Source: pq-sphinx and its kem package

The sibling repository for the onion. This repository imports its `kem`
package at commit `4c390a45aef8`, with no `replace` directive, and takes from
it the `kem.Scheme` interface, fourteen implementations, deterministic-seed
methods, and the public key and ciphertext sizes. Those are the inputs to the
[act sizes](../concepts/act-sizes.md) and to the
[KEM requirements](../concepts/kem-requirements.md) page. Its conventions
(the wiki, the handoff, the style rules) are the ones this repository follows.
See the [raw pointer](../../raw/2026-12-07-pq-sphinx-kem-package.md) for what
is unclear. If a third consumer of `kem` appears, ADR-001 says it should move
to its own module.
