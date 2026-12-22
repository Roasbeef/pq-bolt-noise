---
title: "Source: the Noise ML-KEM draft, for the pre-shared key"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-21-noise-mlkem-draft-psk.md, docs/adr/005-connect-by-node-id.md, draft_test.go, testdata/noise-mlkem-draft.json, cipher.go, machine.go]
---

# Source: the Noise ML-KEM draft, for the pre-shared key

A second reading of the [Noise ML-KEM draft](noise-mlkem-draft.md), at the
same commit `10c739fd`, all 118 lines, filed when the pattern moved to
`X1X1psk0+mlkem` ([ADR-005](../../adr/005-connect-by-node-id.md)). Pointer:
[raw file](../../raw/2026-12-21-noise-mlkem-draft-psk.md). The vectors were
read at commit `03d377315e88765e57083e8805faf3053390de78` of the same
repository; the raw file counts 600 entries, 60 of them `X1X1` patterns.

## What it contributed

The [pattern](../concepts/pqxk-pattern.md): `X1X1mlkem` is `-> e`,
`<- ekem, s`, `-> skem, s`, `<- skem`, and the draft's modifier applies to
PSK patterns, which gives the name `Noise_X1X1psk0+mlkem_...`. The token
rules for the pre-shared key: `psk` is MixKeyAndHash(psk), and the modifier
adds after every `psk` a 16-byte random nonce `r`, processed as MixHash(r)
then MixKey(r). With `r` in place, `e` is only MixHash of the public key,
where plain Noise PSK patterns also run MixKey on every ephemeral key. The
code follows these rules in `mixPSK` and in the new `mixKeyAndHash` of
`cipher.go`.

Four `X1X1psk0+mlkem` entries are copied unchanged into
`testdata/noise-mlkem-draft.json`, replacing the four `X1Kmlkem` entries
copied before: MLKEM768 with ChaChaPoly and SHA256, MLKEM1024 with
ChaChaPoly and BLAKE2s, MLKEM768+P521 with AESGCM and SHA512, and
MLKEM1024+P521 with AESGCM and BLAKE2b. The first has this repository's
cipher and hash. The vector fields `init_psks`, `resp_psks` and
`init_nonces` carry the pre-shared key and `r`.

## What was checked

Tested: `TestReferenceMatchesDraftVectors` reproduces every handshake and
transport message and the handshake hash of the four vectors with a second
implementation of the rules above, and `TestMachineMatchesReference` then
checks that the package agrees with it under this repository's parameters.
See [testing](../implementation/testing.md).

## What it does not say

The draft says nothing about what a pre-shared key is for or whether it may
be public. Using the public transport id as the pre-shared key, and checking
the static key of act two against it, are this repository's choices,
recorded in ADR-005 and the spec's choices table. The reading contradicts
no earlier source; it replaces the pattern the wiki described, and the
pages that described `X1Kmlkem` as current were updated with it. Nothing in
the draft is a security proof.
