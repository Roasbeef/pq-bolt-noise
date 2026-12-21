---
title: The BOLT 8 symmetric layer
type: concept
updated: 2026-12-21
sources: [AGENTS.md, docs/spec/pq-transport.md, cipher.go, transport.go, transport_test.go]
---

# The BOLT 8 symmetric layer

Everything after the key agreement is symmetric and rests on no discrete
logarithm, so it is kept from BOLT 8 unchanged: the prologue `lightning`,
HKDF-SHA256, SHA-256, ChaCha20-Poly1305 with 256-bit keys and BOLT 8's nonce
encoding, the version byte and 16-byte tag per act, the two-byte
length-prefixed transport framing, and key rotation when a nonce reaches
1,000. Each message uses two nonces, so a key covers 500 messages.

The code is split along that line. `cipher.go` holds the cipher state and the
Noise symmetric state (`MixKey`, `MixHash`, `EncryptAndHash`, `Split`) and
never mentions a KEM. `transport.go` holds the framing. `machine.go` holds
the X1Kmlkem steps. See the [code map](../implementation/code-map.md).

How it is known to be BOLT 8's: `TestBolt8TransportVectors` starts from BOLT
8's final chaining key and initiator send key and checks that 1,002 messages
of "hello" encrypt to the listed ciphertexts, across both key rotations. The
values are copied from BOLT 8's appendix (see the
[BOLT 8 source page](../sources/bolt8-transport.md)). AGENTS.md says to change
the symmetric layer only together with that test's source. The handshake's
own key schedule is not tested against BOLT 8, since the acts differ; it is
covered by this repository's vectors, which are self-generated.

The protocol name is the one place the layer meets the KEM:
`Noise_X1Kmlkem_<kem>_ChaChaPoly_SHA256`. See [KEM requirements](kem-requirements.md).
