# The Noise ML-KEM draft

Pointer, filed 2026-12-21. This file does not reproduce the document.

- Document: `NoiseMLKEM.md` in https://github.com/noiseprotocol/noise_update,
  read at commit `10c739fd` (2026-12-11). It describes itself as an early
  draft, and its text contains no security proof.
- Vectors: `snow-mlkem/tests/vectors/mlkem.json` in the same repository, at
  commit `03d377315e88765e57083e8805faf3053390de78`, licensed Apache-2.0 or
  MIT. Two entries are copied unchanged into
  `testdata/noise-mlkem-draft.json`.

## What was taken from it

- The `X1Kmlkem` pattern: `<- s`, then `-> e, skem`, `<- ekem`, `-> s`,
  `<- skem`.
- The token rules: `ekem` hashes the ciphertext in the clear, `skem` sends it
  through EncryptAndHash, and each then mixes the secret into the key.
- The names `MLKEM768` and `MLKEM1024`, the only two KEMs it allows as the
  first algorithm. Hybrids append a curve, as in `MLKEM768+P521`.

## What was not taken

The hybrid encoding (ML-KEM first, x-only NIST points, concatenated secrets),
the PSK `r` token and the other patterns.
