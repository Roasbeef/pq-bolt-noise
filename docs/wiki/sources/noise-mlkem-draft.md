---
title: "Source: the Noise ML-KEM draft"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-21-noise-mlkem-draft.md, docs/raw/2026-12-21-noise-mlkem-draft-psk.md, docs/adr/002-noise-draft-x1kmlkem.md, docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/005-connect-by-node-id.md, draft_test.go, testdata/noise-mlkem-draft.json]
---

# Source: the Noise ML-KEM draft

The Noise project's own draft for ML-KEM, an update to the
[Noise framework](noise-framework.md), read at commit `10c739fd`. It is an
early draft and carries no security proof. It was read twice, and each
reading has its own pointer: the first for `X1Kmlkem`, its names and the
token rules ([raw file](../../raw/2026-12-21-noise-mlkem-draft.md)), and the
second for `X1X1mlkem` and the pre-shared key modifier, summarized on [its
own page](noise-mlkem-draft-psk.md).

## What it contributed

The current [pattern](../concepts/pqxk-pattern.md) is the draft's
`X1X1mlkem` with `psk0`, `Noise_X1X1psk0+mlkem_...`
([ADR-005](../../adr/005-connect-by-node-id.md)). The token rules are the
draft's: `ekem` hashes the ciphertext in the clear, `skem` sends it through
EncryptAndHash, and each then mixes the secret into the key. So are the
names `MLKEM768` and `MLKEM1024`, and the `+` that joins a hybrid's halves.

Draft 0 of the spec used the draft's `X1Kmlkem` (`<- s`, then
`-> e, skem`, `<- ekem`, `-> s`, `<- skem`), with `e` before `skem` in the
first message where Post Quantum Noise has them the other way round.
[ADR-002](../../adr/002-noise-draft-x1kmlkem.md) followed the draft in that
order and in the protocol name; ADR-005 replaced the pattern.

It also publishes vectors. None has exactly this repository's prologue,
empty payloads and transport id as the pre-shared key, so `draft_test.go`
reproduces four `X1X1psk0+mlkem` vectors with a second implementation and
then compares that implementation with the package; see
[testing](../implementation/testing.md). The four `X1Kmlkem` vectors copied
for draft 0 were replaced.

## Where this repository differs

The draft allows only ML-KEM-768 and ML-KEM-1024 as the first algorithm, and
its hybrids concatenate ML-KEM first with an x-only curve point. This
repository's `hybrid` package builds its hybrids the same way, but with
libp521's packed P-521 points, which keep the parity of y in the same 66
bytes, so they are named `P521packed` and do not interoperate with the
draft's `P521` ([ADR-003](../../adr/003-draft-hybrids-packed-p521.md)). The
draft's two `X1X1psk0+mlkem` P-521 vectors are reproduced through that code
with the parity bit cleared. The other [suites](../concepts/kem-requirements.md)
here, the pq-sphinx hybrids included, use the draft's pattern with this
repository's own names. The draft does not say what a pre-shared key is for
or whether it may be public; using the public transport id is this
repository's choice. The version byte, the act framing and the transport
framing are BOLT 8's and are outside the draft. [The blog
post](confer-hybrid-noise.md) argues for the hybrid form.
