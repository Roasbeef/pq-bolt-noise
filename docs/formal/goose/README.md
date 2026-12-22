# The Go code in Goose

A [Goose](https://github.com/goose-lang/goose) translation of the Go package
`pqnoise` into Lean, and [Perennial](https://github.com/mit-pdos/perennial)
proofs about the bodies of five of its functions. Where the
[Lean model](../lean/README.md) says what the handshake should compute, these
proofs say what the Go code does compute, and two of them tie the Go result
to the model.

Nothing here is a security proof. The theorems are functional
specifications of single Go functions, proved relative to the trusted parts
listed below.

The layout follows libp521's `lean-goose` workspace: generated code and
proof instances are committed, and `check.sh` regenerates them from the Go
source and the pinned Perennial and compares them byte for byte, so the
proofs cannot drift from the code without the check failing.

## What is translated

| Package | Config | Translated |
| --- | --- | --- |
| `github.com/roasbeef/pq-bolt-noise` | `Code/github_com/roasbeef/pq_bolt_noise.toml` | Every declaration, with bodies, `id.go`'s `TransportID`, `NewTransportID`, `transportIDOf` and `String` included. |
| `crypto/cipher` | `Code/crypto/cipher.toml` | The `AEAD` interface type only. |
| `encoding/hex` | `Code/encoding/hex.toml` | Declarations only, no bodies. Perennial has no translation of it, and `TransportID.String` calls `hex.EncodeToString`. |
| `github.com/roasbeef/pq-sphinx/kem` | `Code/github_com/roasbeef/pq_sphinx/kem.toml` | Its type definitions and its four error variables, no bodies. The config is pq-sphinx's own, copied unchanged from its `docs/formal/goose`, skip list and reasons included. |
| `golang.org/x/crypto/chacha20poly1305` | `Code/golang_org/x/crypto/chacha20poly1305.toml` | Declarations only, no bodies. |
| `golang.org/x/crypto/hkdf` | `Code/golang_org/x/crypto/hkdf.toml` | Declarations only, no bodies. |

`crypto/sha256`, `crypto/rand`, `encoding/binary`, `errors`, `fmt`, `hash`,
`io`, `math` and `strings` come from Perennial, which has its own
translation of them and, for `fmt.Errorf`, `errors.New` and
`binary.LittleEndian.PutUint64`, proved specifications that the proofs here
use.

`GeneratedProof/` holds the typed points-to instances. For `pqnoise` and
`kem` it is proofgen's output, compared by `check.sh`. For the other four
external packages (`crypto/cipher`, `encoding/hex`, `chacha20poly1305` and
`hkdf`) it is a hand-written stub of one import, as libp521 does
for `sha3`: with no types translated there are no instances to generate.
The skipped `kem` variables (the scheme values and lattice tables) have no
Lean name, so nothing here can read them; what is trusted for each is the
reason its config gives.

## The proofs

All theorems are in namespace `Perennial`. `Audit.lean` lists every one and
fails the build if any depends on an axiom other than `propext`,
`Classical.choice` and `Quot.sound`. A deliberate `sorry` fed to the same
check was rejected with `uses unexpected axioms [sorryAx]`.

| Go function | Theorem | File | Statement |
| --- | --- | --- | --- |
| `cipherState.nonceBytes` | `wp_nonceBytes` | `Nonce.lean` | Returns four zero bytes and the counter as 64-bit little-endian, and leaves the state unchanged. |
| (model link) | `nonceBytes_model` | `NonceModel.lean` | That result, read as model bytes, is `PqNoise.Harness.nonce` of the counter. |
| `cipherState.advance` | `wp_advance` | `Advance.lean` | Leaves the model state `Cipher.advance H` of the starting state, given `RotateKeySpec H` and a counter below 2^64 - 1. |
| `Machine.checkAct` | `wp_checkAct` | `CheckAct.lean` | Returns nil exactly when the act has the expected length and its first byte is the configured version; both error paths are covered; nothing changes. |
| `Machine.expect` | `wp_expect` | `Step.lean` | Returns nil exactly when the machine is at the given step with the given role; every error path is covered; nothing changes. |
| `Machine.finish` | `wp_finish` | `Step.lean` | Sets the step to `next` when the error is nil and to `stepFailed` otherwise, and changes no other field. |

Helpers in the audit list: `split_model` (Perennial's little-endian split is
the harness's `natLe`), `errorString_method` (an `errors.New` value meets
`fmt`'s string-method specification), `checkAct_args` and `expect_args` (the
`fmt.Errorf` arguments are well formed for their directives) and
`stepName_at` (an entry of `stepNames` through its persistent points-to).

`toCipher` in `Advance.lean` maps a Go `cipherState` to the model's
`PqNoise.Cipher`, so `wp_advance` is the statement that the Go transition
and the model transition agree. The model's schedule theorems
(`Cipher.nonce_lt`, `Cipher.advance_rotates` and the rest in
`docs/formal/lean/PqNoise/Cipher.lean`) then apply to the Go state, with
the same assumptions. The counter bound in `wp_advance` is where Go's
unsigned addition and the model's natural numbers could differ; by
`Cipher.nonce_lt` every reachable counter is below 1000.

The `Machine` theorems take the whole struct, so they cover the `id` field
that holds the responder's transport id: `wp_checkAct` and `wp_expect` give
it back unchanged, and `wp_finish` changes only `step`.

`wp_checkAct` needs the size to be positive, which every act size is.
`wp_expect` needs both step values below 6, the length of `stepNames`,
which holds for every step the package defines.

## What is trusted

| Assumption | Where | Why |
| --- | --- | --- |
| The Goose translator and Perennial's Go semantics | `check.sh` pins the revision | The proofs are about the translation, not the Go compiler's output. |
| `chacha20poly1305`, `hkdf`, `crypto/cipher`, `encoding/hex` and `kem` | interface-only configs; `kem`'s skip reasons | Their bodies are not translated, so any call into them has no specification here. In particular `hex.EncodeToString`, the whole body of `TransportID.String`, has none. |
| `RotateKeySpec H` | `Advance.lean` | `rotateKey` calls HKDF and `chacha20poly1305.New`; its body is not proved, and `wp_advance` takes its effect on the model state as a hypothesis. |
| `noiseReady` | `Ready.lean` | That `ErrState`, `ErrActSize`, `ErrVersion` and `stepNames` hold the values the package initializer gives them. It is a precondition, not proved from the initializer, as libp521 does with `curveReady`. |
| `isPkgInit` is `True` for every package here | `PkgInit.lean` | The package initializer is not proved. |
| `github_com.roasbeef.pq_bolt_noise.Assumptions` | `PkgInit.lean` | Goose's per-package semantic assumptions, taken as a variable. |

## Replaying

```sh
make goose PERENNIAL=/path/to/perennial
```

runs `check.sh`, which:

1. refuses a Perennial checkout that is not at
   `4b18a8f4bb14e57a2eec31007f881afa45711f2e` or has a tracked file
   changed, and compares Perennial's `lean-toolchain` with this directory's
   (`leanprover/lean4:v4.34.1`);
2. builds `goose` and `proofgen` from that checkout and `lake build`s the
   Perennial modules the proofs import;
3. regenerates `Code/` and `GeneratedProof/` for `pqnoise` into a temporary
   directory and compares the six translated files and the generated proof
   instances with the committed ones;
4. compiles `PqNoise/Prims`, `PqNoise/Cipher`, `PqNoiseHarness/Sha256` and
   `PqNoiseHarness/ChaChaPoly` from `docs/formal/lean` with Perennial's Lean
   into the temporary directory, leaving that workspace's own `v4.36.0`
   toolchain and build alone;
5. compiles the stubs, the generated code and the proof files with warnings
   as errors, and runs `Audit.lean`.

It is not part of `make check`. With Perennial already built, one run on
2026-12-21 took 55.979 s of wall time (`time` output: 42.93 s user, 22.92 s
system), including the `goose` and `proofgen` build and the `lake build`
step. A run with one byte appended to the committed
`Code/encoding/hex.lean` failed at the `cmp` step, as it should.

Tools for that run: Lean 4.34.1, Go 1.27.3.

## What is not done

The proofs cover five functions. The handshake acts (`GenActOne`,
`RecvActOne` and the rest), `NewInitiator`, `NewResponder` and
`newMachine`, `mixPSK`, `WriteMessage` and `ReadMessage`, `encrypt` and
`decrypt`, the symmetric state's hash chain, `mixKeyAndHash` and key split,
`initializeKey`, `rotateKey`, and the transport id functions
(`NewTransportID`, `transportIDOf` and `String`) are translated but not
proved. The comparison of a received static key with the transport id in
`recvActTwo` is among them. None
of the handshake theorems in the Lean model (correctness, transcript
agreement, rejection of altered acts) has a counterpart here yet; those
need specifications for the KEM, HKDF and AEAD calls, which are opaque in
this translation. The package initializer is not proved, so `noiseReady` is
assumed. No theorem here says anything about timing or about concurrent
use of a `Machine`.
