# BOLT 8: Encrypted and Authenticated Transport

Pointer, filed 2026-12-07. This file does not reproduce the document.

- Document: https://github.com/lightning/bolts/blob/master/08-transport.md
- Revision read: not recorded in any document of this repository. The
  repository's documents cite the master branch without a commit.

## What the repository's documents say was used

The design draft and the spec state BOLT 8's handshake as
`Noise_XK_secp256k1_ChaChaPoly_SHA256`, with acts of 50, 50 and 66 bytes, a
version byte of 0, the prologue `lightning`, ChaCha20-Poly1305 with
256-bit keys, HKDF with SHA-256, the length-prefixed transport framing, and
key rotation after 1,000 nonces. The design draft says all of this "is
stated in BOLT 8".

The "Message Encryption Tests" of BOLT 8's appendix were copied into
`transport_test.go` (`TestBolt8TransportVectors`): the final chaining key,
the initiator's send key, and the ciphertexts of 1002 messages of "hello".
The test's comment records that lnd's brontide test carries the same
values.

## What is unclear

Whether the whole of BOLT 8 was read, and on what date, is not recorded.
The handshake test vectors of BOLT 8's appendix are not used anywhere: they
cover the elliptic curve handshake, which this repository replaces. Whether
the document has changed since the appendix values were copied was not
checked.
