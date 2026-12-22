---
title: "Source: BOLT 8"
type: source
updated: 2026-12-21
sources: [docs/raw/2026-12-07-bolt8-transport.md, docs/spec/pq-transport.md]
---

# Source: BOLT 8

The Lightning transport specification, `Noise_XK_secp256k1_ChaChaPoly_SHA256`.
This repository's baseline: three acts of 50, 50 and 66 bytes, 166 in total,
and everything symmetric after them. The revision read and the date are not
recorded; see the [raw pointer](../../raw/2026-12-07-bolt8-transport.md).

What is known to have been used is BOLT 8's message encryption test vectors,
which `TestBolt8TransportVectors` reproduces. That is the evidence for the
[symmetric layer](../concepts/bolt8-symmetric-layer.md) being BOLT 8's. BOLT 8's
handshake vectors are not used, since the handshake they cover is replaced.
The spec's "Differences from BOLT #8" table is the place to see what changes:
the protocol name, what the initiator needs in advance (a 32-byte transport
id in place of a 33-byte public key), four acts for three, act contents,
when each side is authenticated, and the version byte.
