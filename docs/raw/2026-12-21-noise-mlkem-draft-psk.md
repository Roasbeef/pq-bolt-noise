# The Noise ML-KEM draft, for the pre-shared key

Pointer, filed 2026-12-21. This file does not reproduce the document. It
records what was taken from the same draft as
[2026-12-21-noise-mlkem-draft.md](2026-12-21-noise-mlkem-draft.md) when the
pattern moved to `X1X1psk0+mlkem`.

- Document: `NoiseMLKEM.md` in https://github.com/noiseprotocol/noise_update,
  read at commit `10c739fd` (2026-12-11), all 118 lines.
- Vectors: `snow-mlkem/tests/vectors/mlkem.json` at commit
  `03d377315e88765e57083e8805faf3053390de78`, licensed Apache-2.0 or MIT. It
  has 600 entries, 60 of them `X1X1` patterns. Four `X1X1psk0+mlkem` entries
  are copied unchanged into `testdata/noise-mlkem-draft.json`, replacing the
  four `X1Kmlkem` entries copied before.

## What was taken from it

- The `X1X1mlkem` pattern: `-> e`, `<- ekem, s`, `-> skem, s`, `<- skem`.
- That the modifier applies to PSK patterns, with names such as
  `Noise_IKnoss+psk0+mlkem_...`, which gives `Noise_X1X1psk0+mlkem_...`.
- The rule that the modifier adds an `r` after every `psk`, a 16-byte random
  nonce processed as MixHash(r) then MixKey(r), and that `e` is then only
  MixHash(public key). In plain Noise a PSK pattern instead runs MixKey on
  every ephemeral public key.
- `psk`: MixKeyAndHash(psk).
- The vector fields `init_psks`, `resp_psks` and `init_nonces`.

## What was checked

The tests reproduce the four copied vectors, every handshake and transport
message and the handshake hash, with a second implementation of the rules
above. One of them, `Noise_X1X1psk0+mlkem_MLKEM768_ChaChaPoly_SHA256`, has
this repository's cipher and hash.

## What was not taken

The draft says nothing about what a pre-shared key is for or whether it may
be public. Using a public transport id as one is this repository's choice
([ADR-005](../adr/005-connect-by-node-id.md)).
