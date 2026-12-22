---
title: Testing
type: implementation
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/005-connect-by-node-id.md, draft_test.go, docs/next.md, README.md, machine_test.go, transport_test.go, vectors_test.go, fuzz_test.go, seec_test.go, example_test.go, testdata/vectors.json, testdata/noise-mlkem-draft.json]
---

# Testing

The tests were rewritten on 2026-12-21 with the move to `X1X1psk0+mlkem`.
`make check` passes on that tree, with coverage at 99.7% of the handshake
package's statements and 93.9% of the `hybrid` package's (measured
2026-12-21). The one uncovered statement is in `machine.go`: a
non-ciphertext error from `Decapsulate`, which no implemented scheme returns
for a key of its own type. The parse failure of an act two static key that
does hash to the transport id was uncovered at first; `TestBadKeyWithValidTag`
now reaches it by giving the initiator the id of a key the scheme does not
accept, and fails if the check is removed.

## What each group establishes

| Tests | What they establish |
|---|---|
| `TestHandshakeAllSchemes`, `TestDeterministic` | Both ends derive the same keys and hashes for all 16 schemes, the 14 of `kem.All()` and the 2 of `hybrid.All()`, the acts have the spec's lengths, messages flow both ways. |
| `TestBitFlipProperty`, `TestBitFlipFields`, `TestBitFlipExhaustive` | A flipped bit anywhere in an act is rejected: every bit of every act for DHKEM-secp256k1, the first and last bit of every field for four schemes, random bits by a property test. The tags are 16 bytes in acts of thousands, which is why the field edges are flipped; keep `TestBitFlipFields` in step when a field is added. |
| `TestWrongTransportID`, `TestTransportID` | An initiator with the wrong transport id fails act one and the responder has nothing to send; the id is BIP 340's tagged hash with the tag `lightning/transport_id`, computed without the package's code. |
| `TestImpostorOwnKey`, `TestImpostorVictimKey` | An impostor that knows the id and answers with its own key is refused with `ErrTransportID` before act three. One that sends the real responder's key gets act two accepted, as it must, but can neither read act three's static key nor build an accepted act four. |
| `TestMismatchedParams`, `TestActLengths`, `TestOutOfOrder`, `TestConstructorErrors` | Wrong version or protocol name, truncated and overlong acts, out-of-order and repeated calls, bad constructor input. |
| `TestRemoteStaticGate`, `TestInitiatorImpersonation`, `TestBadKeyWithValidTag`, `TestStaticTagChecked` | The responder is authenticated only after act four and the [initiator](../concepts/four-acts-and-initiator-authentication.md) only after its first transport message, and a forged act built over a skipped field fails. |
| `TestExplicitRejectionIsAuth`, `TestDecapFailureNotSkipped`, `TestRandomnessFailure` | [Decapsulation failures](../concepts/kem-requirements.md) surface as `ErrAuth` and are never skipped. |
| `TestBolt8TransportVectors` | The symmetric layer reproduces BOLT 8's message encryption vectors. |
| `TestMaxMessage`, `TestKeyRotation`, `TestTamperedMessage`, `TestReadBodyChecks`, `TestIOErrors` | The largest message, rotation on both ends, and transport error paths. |
| `TestReferenceMatchesDraftVectors`, `TestMachineMatchesReference` | A second implementation of the pattern in `draft_test.go`, which shares only the KEM with the package, reproduces four published `X1X1psk0+mlkem` vectors of the [Noise ML-KEM draft](../sources/noise-mlkem-draft-psk.md): MLKEM768 with ChaChaPoly and SHA256, MLKEM1024 with ChaChaPoly and BLAKE2s, MLKEM768+P521 with AESGCM and SHA512, and MLKEM1024+P521 with AESGCM and BLAKE2b. The two hybrids run through the `hybrid` package over a test-only x-only P-521 (`xOnlyP521`), so they check the order of the halves and the concatenation. The package then has to produce its acts, hash and transport keys for all 16 schemes. |
| `hybrid` package tests | Round trip and layout of both hybrids (each half equals ML-KEM's or P-521's own output), the names, that a flipped parity bit changes the secret, that a set spare bit, an x not below p and an off-curve x are refused as a public key half (`ErrPublicKey`) and as a ciphertext half (`ErrCiphertext`), a bad ML-KEM half, every length and key type check, and zero or out-of-range P-521 scalars. |
| `TestFromScheme` | The `kem.Scheme` adapter: nil gives nil, which `NewParams` refuses, and errors pass through. |
| `TestProtocolName` | The names of the plain ML-KEM suites are the draft's, and no two schemes share a name. |
| `TestVectors` | Regenerates every field of `testdata/vectors.json` from the inputs the file records. |
| `TestSEECReader` | The [SEEC](../concepts/seec.md) reader's behavior. |
| `FuzzRecvActOne`, `FuzzRecvActFour` | Neither reader panics or accepts anything but the honest act. `make fuzz` ran 30 seconds each on the current code on 2026-12-21, no failure. |

## Vectors

`testdata/vectors.json` holds one handshake each for ML-KEM-768,
DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768 and ML-KEM-768+P521packed:
the seeds, keys, the responder's transport id, act one's nonce, `ck` and `h`
after each act, the four acts, both transport keys, and messages that cross
both key rotations (messages 0, 1, 500, 501, 1000 and 1001 of 1,002). The
vectors are self-generated. They catch regressions, not a shared misreading
of the spec, and no independent implementation has consumed them. The
draft's vectors narrow that gap for the pattern, the pre-shared key and the
key schedule: they were made by others. They use a pre-shared key that is
not a transport id, another prologue and non-empty payloads, and do not
cover the version byte, the prologue `lightning`, pq-sphinx's hybrids, or
the parity bit of packed P-521.

## Mutation check

A scripted pass removed 33 rejecting checks one at a time and ran the tests,
on the `X1Kmlkem` code. Every removal made a test fail except one, which
[the handoff](../../next.md) explains. Whether the pass was repeated on the
current code is not recorded. The new check of act two's key against the
transport id was tried on its own on 2026-12-21, in a copy of the tree:
removing it makes `TestImpostorOwnKey` fail. The
ProVerif variant `broken-no-idcheck` shows what its removal costs in the
model.

## Review

For draft 0, one read-only review in fresh context compared each act of the
spec with the code step by step and found no disagreement. No such review of
the current pattern is recorded.
