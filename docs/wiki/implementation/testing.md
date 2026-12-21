---
title: Testing
type: implementation
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, draft_test.go, docs/next.md, README.md, machine_test.go, transport_test.go, vectors_test.go, fuzz_test.go, seec_test.go, example_test.go, testdata/vectors.json]
---

# Testing

All of this was run on 2026-12-07 unless noted, and the tests again on
2026-12-21 after act one's fields were swapped, with the fuzz targets and the mutations
of act one's reader, but not the full mutation pass. `make check` passes, with
coverage at 99.7% of statements. The one uncovered branch is a non-ciphertext
error from `Decapsulate`, which no implemented scheme returns for a key of its
own type (stated in the handoff).

## What each group establishes

| Tests | What they establish |
|---|---|
| `TestHandshakeAllSchemes`, `TestDeterministic` | Both ends derive the same keys and hashes for all 16 schemes, the 14 of `kem.All()` and the 2 of `hybrid.All()`, the acts have the spec's lengths, messages flow both ways. |
| `TestBitFlipProperty`, `TestBitFlipFields`, `TestBitFlipExhaustive` | A flipped bit anywhere in an act is rejected: every bit of every act for DHKEM-secp256k1, the first and last bit of every field for three schemes, random bits by a property test. The tags are 16 bytes in acts of thousands, which is why the field edges are flipped; keep `TestBitFlipFields` in step when a field is added. |
| `TestWrongResponderStatic`, `TestMismatchedParams`, `TestActLengths`, `TestOutOfOrder`, `TestNewMachineErrors` | Wrong static key, wrong version or protocol name, truncated and overlong acts, out-of-order and repeated calls, bad constructor input. |
| `TestRemoteStaticGate`, `TestInitiatorImpersonation`, `TestBadKeyWithValidTag`, `TestActThreeStaticTagChecked` | The [initiator is not authenticated](../concepts/four-acts-and-initiator-authentication.md) until its first transport message, and a forged act built over a skipped secret fails. |
| `TestExplicitRejectionIsAuth`, `TestDecapFailureNotSkipped`, `TestRandomnessFailure` | [Decapsulation failures](../concepts/kem-requirements.md) surface as `ErrAuth` and are never skipped. |
| `TestBolt8TransportVectors` | The symmetric layer reproduces BOLT 8's message encryption vectors. |
| `TestMaxMessage`, `TestKeyRotation`, `TestTamperedMessage`, `TestReadBodyChecks`, `TestIOErrors` | The largest message, rotation on both ends, and transport error paths. |
| `TestReferenceMatchesDraftVectors`, `TestMachineMatchesReference` | A second implementation of the pattern in `draft_test.go`, which shares only the KEM with the package, reproduces four published X1Kmlkem vectors of the [Noise ML-KEM draft](../sources/noise-mlkem-draft.md): ML-KEM-768 with ChaChaPoly and BLAKE2s, ML-KEM-1024 with AESGCM and BLAKE2s, MLKEM768+P521 with AESGCM and BLAKE2s, and MLKEM1024+P521 with AESGCM and SHA256. The two hybrids run through the `hybrid` package over a test-only x-only P-521 (`xOnlyP521`), so they check the order of the halves and the concatenation. The package then has to produce its acts, hash and transport keys for all 16 schemes. |
| `hybrid` package tests | Round trip and layout of both hybrids (each half equals ML-KEM's or P-521's own output), the names, that a flipped parity bit changes the secret, that a set spare bit, an x not below p and an off-curve x are refused as a public key half (`ErrPublicKey`) and as a ciphertext half (`ErrCiphertext`), a bad ML-KEM half, every length and key type check, and zero or out-of-range P-521 scalars. 94.5% of statements. |
| `TestFromScheme` | The `kem.Scheme` adapter: nil gives nil, which `NewParams` refuses, and errors pass through. |
| `TestProtocolName` | The names of the plain ML-KEM suites are the draft's, and no two schemes share a name. |
| `TestVectors` | Regenerates every field of `testdata/vectors.json` from the inputs the file records. |
| `TestSEECReader` | The [SEEC](../concepts/seec.md) reader's behavior. |
| `FuzzRecvActOne`, `FuzzRecvActFour` | Neither reader panics or accepts anything but the honest act. `make fuzz` ran 30 seconds each, no failure. |

## Vectors

`testdata/vectors.json` holds one handshake each for ML-KEM-768,
DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768 and ML-KEM-768+P521packed: the seeds, keys, `ck`
and `h` after each act, the four acts, both transport keys, and messages that
cross both key rotations (messages 0, 1, 500, 501, 1000 and 1001 of 1,002).
The vectors are self-generated. They catch regressions, not a shared
misreading of the spec, and no independent implementation has consumed them.
The draft's vectors narrow that gap for the pattern and the key schedule: they
were made by others. They do not cover the version byte, the prologue
`lightning`, pq-sphinx's hybrids, or the parity bit of packed P-521.

## Mutation check

A scripted pass removed 33 rejecting checks one at a time and ran the tests.
Every removal made a test fail except one: in `RecvActFour`, the tag check on
the encrypted ciphertext. With it removed the ciphertext comes back nil, and
every implemented KEM rejects a nil ciphertext as the wrong length, which
surfaces as the same `ErrAuth`. The check stays, since going on with no
ciphertext is wrong whatever the KEM does.

## Review

One read-only review in fresh context compared each act of the spec with the
code step by step and found no disagreement.
