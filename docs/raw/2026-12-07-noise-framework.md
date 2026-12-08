# The Noise Protocol Framework

Pointer, filed 2026-12-07. This file does not reproduce the document.

- Document: https://noiseprotocol.org/noise.html (Trevor Perrin)
- Revision read: not recorded in any document of this repository.

## What the repository's documents say was used

The spec lists it as reference 3. The spec and ADR-001 say the handshake
applies "the Noise rules for MixHash, MixKey, EncryptAndHash and Split
token by token", and that `e` is sent in the clear and hashed "as the Noise
framework does". Post Quantum Noise's prose, as read, also says Noise
encrypts every message part once a key exists "except the ephemeral key
shares".

## What is unclear

The documents do not say whether the framework document was read in full,
or whether the rules were taken from BOLT 8 and from Post Quantum Noise's
account of them. The handoff states one check that was not made: whether
the characters `-` and `+` in KEM names fit the framework's rules for
protocol names. Noise's hybrid forward secrecy extension is named in the
design draft and the ADR as the rejected alternative; no document records
reading its text.
