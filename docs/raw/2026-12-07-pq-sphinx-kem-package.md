# pq-sphinx: the kem package and its documents

Pointer, filed 2026-12-07. This is a sibling repository, not an external
paper, but this repository imports it and quotes it.

- Repository: https://github.com/Roasbeef/pq-sphinx
- Module: `github.com/roasbeef/pq-sphinx`, imported at commit
  `4c390a45aef8` (`go get github.com/roasbeef/pq-sphinx@main` on
  2026-12-07), with no `replace` directive. Source: `docs/next.md`.

## What the repository's documents say was used

The `kem.Scheme` interface, its fourteen implementations from `kem.All()`
(ML-KEM, Kaiburr, DHKEM over secp256k1, secp384k1 and P-521, and the
hybrids), its deterministic-seed methods (`DeriveKeyPair`, and
`Encapsulate` with a seed), its requirement that every ciphertext-dependent
failure wraps one error, and the public key and ciphertext sizes in its
README. The hybrid combiner's argument that a hybrid holds if either half
holds is prose in pq-sphinx's spec, not a proof; the design draft and the
spec say so.

## What is unclear

The code was used through the module, and the tests of this repository run
against it. No document records a read of pq-sphinx's own tests or of its
ProVerif and Lean models beyond the statement that pq-sphinx's model hit
non-terminating runs on a variant like the one tried here. The size
figures in the design draft were first worked out from pq-sphinx's README
and then replaced by `make sizes` output.
