---
title: Code map
type: implementation
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/005-connect-by-node-id.md, params.go, id.go, cipher.go, machine.go, transport.go, seec.go, cmd/actsize/main.go, scripts/doc_check.sh, Makefile, AGENTS.md]
---

# Code map

The root package is `pqnoise`. It defines its own `KEM` interface, imports
pq-sphinx's `kem` package for key types and errors, and names no concrete
scheme. The files are split so that the pattern reads as the pattern
and nothing else.

| File | Holds |
|---|---|
| `kem.go` | `KEM`: pq-sphinx's `kem.Scheme` with a byte-slice shared secret, since the draft's hybrids give 98 bytes. `FromScheme` adapts a `kem.Scheme`, and the `generateKey` and `encapsulate` helpers draw seeds from the Machine's randomness. |
| `hybrid/` | The package `hybrid`: the Noise ML-KEM draft's hybrids, `MLKEM768P521` and `MLKEM1024P521` (ML-KEM first, then P-521 in libp521's packed form, everything concatenated), over a small `DH` interface. Imports pq-sphinx's ML-KEM and libp521, never the root package. See [ADR-003](../../adr/003-draft-hybrids-packed-p521.md). |
| `params.go` | `Params`: a version byte and a `KEM`, which together are a suite. `NewParams`, `ProtocolName`, and the act size methods `ActOneSize` through `ActFourSize` and `HandshakeSize`. The AEAD and hash are BOLT 8's and are not parameters. |
| `cipher.go` | The [BOLT 8 symmetric layer](../concepts/bolt8-symmetric-layer.md): `cipherState` (ChaCha20-Poly1305, nonce encoding, rotation) and `symmetricState` (`mixKey`, `mixHash`, `encryptAndHash`, `decryptAndHash`, `split`), and Noise's `mixKeyAndHash` for the pre-shared key. No KEM. |
| `id.go` | `TransportID`, the 32-byte tagged hash (tag `lightning/transport_id`) of a static public key that names a node in a URI and is act one's pre-shared key, with `NewTransportID` and `String`. See [node keys](../concepts/node-keys-and-discovery.md). |
| `machine.go` | `Machine`, in the shape of lnd's brontide `Machine`, running the [X1X1psk0+mlkem pattern](../concepts/pqxk-pattern.md). `NewInitiator` takes the responder's transport id and `NewResponder` computes its own; then the eight act methods (`GenActOne` through `RecvActFour`), and `RemoteStatic`, which returns the peer's key only once the peer is authenticated. A step field enforces order and role; any failure is terminal (`ErrState` afterwards). Not safe for concurrent use. Errors: `ErrState`, `ErrActSize`, `ErrVersion`, `ErrAuth`, `ErrTransportID` (act two's key does not hash to the id), `ErrNotAuthenticated`, `ErrKeys`. |
| `transport.go` | BOLT 8's framing: `WriteMessage`, `ReadHeader`, `ReadBody`, `ReadMessage`, `MaxMessageSize` of 65,535. |
| `seec.go` | The optional [SEEC](../concepts/seec.md) randomness reader. |
| `cmd/actsize/main.go` | Prints the [act size](../concepts/act-sizes.md) table for every scheme from the `Params` methods. Run by `make sizes`. |
| `scripts/doc_check.sh` | The documentation check, run by `make doc-check`. See below. |

There is no `net.Conn` wrapper. Reading acts off a connection, timeouts and
the wrapper are left to the caller; `example_test.go` shows the call order and
runs under `go test` with its output checked.

## Gates

`make check` runs gofmt, `go vet`, the race tests, the coverage run and the
doc check. The race run and the coverage run are separate commands, as in
pq-sphinx. `make fuzz`, `make sizes`, `make vectors`, `make proverif`, `make
proverif-shared-key`, `make lean`, `make easycrypt`, `make goose` and `make
vcvio` are separate; `make vectors` is run on purpose after an intended wire
format change, never to make a test pass.

## The doc check

`scripts/doc_check.sh` fails on a relative markdown link that does not
resolve (files under `docs/raw/` are skipped), on a file under `docs/wiki/`
that is not listed in `docs/index.md`, on a wiki page that does not start
with YAML frontmatter holding `title`, `type`, `updated` and `sources`, and on
a wiki page with no inbound link from another page.
