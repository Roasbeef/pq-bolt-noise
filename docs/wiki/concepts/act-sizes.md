---
title: Act sizes
type: concept
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, hybrid/hybrid.go, README.md, docs/spec/pq-transport.md, docs/design.md, cmd/actsize/main.go, params.go]
---

# Act sizes

For a KEM with public key size `P` and ciphertext size `C`, the acts are
`1+P+C+16`, `1+C+16`, `1+P+32` and `1+C+32` bytes: a version byte, the
contents, and a 16-byte tag, with a second tag where a field is encrypted
(the static key in act three, the ciphertext in act four). The formulas are
the spec's, and `Params.ActOneSize` through `Params.ActFourSize` compute
them. `TestHandshakeAllSchemes` checks every act of every scheme against
them.

The figures below are the output of `make sizes` on 2026-12-07, which calls
the same `Params` methods the handshake uses (selected rows).

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| ML-KEM-768 | 1,184 | 1,088 | 2,289 | 1,105 | 1,217 | 1,121 | 5,732 |
| Kaiburr-1792 | 2,720 | 3,072 | 5,809 | 3,089 | 2,753 | 3,105 | 14,756 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 2,385 | 1,153 | 1,265 | 1,169 | 5,972 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 2,423 | 1,172 | 1,284 | 1,188 | 6,067 |
| ML-KEM-768+P521packed | 1,250 | 1,154 | 2,421 | 1,171 | 1,283 | 1,187 | 6,062 |

The README and the spec have more rows. A handshake happens once per
connection, so even the largest total is small next to one onion packet; that
comparison is the design draft's, and it does not give the packet size.

Two sizes bear on open questions. Act one is 2,289 bytes for ML-KEM-768 and
costs the responder one decapsulation before anything is authenticated, which
is the [denial of service](../open-questions.md) question. And the responder's
static public key, 1,184 bytes for ML-KEM-768, must reach the initiator
before act one, which is the [node URI](node-keys-and-discovery.md) question.
The design draft's hand-worked table matched `make sizes` in every cell
(stated in the log).
