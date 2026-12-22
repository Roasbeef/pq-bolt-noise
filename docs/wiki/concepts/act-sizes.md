---
title: Act sizes
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/adr/005-connect-by-node-id.md, README.md, cmd/actsize/main.go, params.go, machine_test.go]
---

# Act sizes

For a KEM with public key size `P` and ciphertext size `C`, the acts of the
[X1X1psk0+mlkem pattern](pqxk-pattern.md) are `1+16+P+16`, `1+C+P+32`,
`1+C+P+48` and `1+C+32` bytes: a version byte, the contents, and a 16-byte
tag, with a second tag on every encrypted field. Act one carries the 16-byte
nonce `r` and the ephemeral key; act two the ciphertext and the responder's
encrypted static key; act three the encrypted ciphertext and the initiator's
encrypted static key; act four the encrypted ciphertext. In total that is
`148 + 3P + 3C` bytes. The formulas are the spec's, and `Params.ActOneSize`
through `Params.ActFourSize` compute them. `TestHandshakeAllSchemes` checks
every act of every scheme against the formulas written out from `P` and `C`.

The figures below are the output of `make sizes` on 2026-12-21, which calls
the same `Params` methods the handshake uses (selected rows).

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| ML-KEM-768 | 1,184 | 1,088 | 1,217 | 2,305 | 2,321 | 1,121 | 6,964 |
| Kaiburr-1792 | 2,720 | 3,072 | 2,753 | 5,825 | 5,841 | 3,105 | 17,524 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 1,265 | 2,401 | 2,417 | 1,169 | 7,252 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 1,284 | 2,439 | 2,455 | 1,188 | 7,366 |
| ML-KEM-768+P521packed | 1,250 | 1,154 | 1,283 | 2,437 | 2,453 | 1,187 | 7,360 |

The README and the spec have more rows. A handshake happens once per
connection, so even the largest total is small next to one onion packet; that
comparison is the design draft's, and it does not give the packet size.

Draft 0's `X1Kmlkem` sent `1+P+C+16`, `1+C+16`, `1+P+32` and `1+C+32` bytes,
6,062 in total for the mandatory suite (as `make sizes` printed it then, and
as ADR-005 and the spec quote it). The current pattern costs 1,298 bytes
more, because the responder's static key now travels in act two instead of
being known in advance, and the ciphertext to it moves from act one to act
three.

Two sizes bear on open questions. Act one is 1,283 bytes for the mandatory
suite and costs the responder no decapsulation, only two `HKDF` calls and an
AEAD check; a peer that knows the transport id, which for an announced node
is anyone, gets act two, 2,437 bytes, after one encapsulation. That is the
[denial of service](../open-questions.md) question. The responder's static
public key, 1,250 bytes for the mandatory suite, no longer has to reach the
initiator in advance: a [node URI](node-keys-and-discovery.md) carries the
32-byte transport id instead.
