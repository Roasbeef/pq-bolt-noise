---
title: SEEC randomness hardening
type: concept
updated: 2026-12-07
sources: [docs/spec/pq-transport.md, seec.go, seec_test.go, docs/raw/2026-12-07-pq-noise-paper.md]
---

# SEEC randomness hardening

Post Quantum Noise uses static-ephemeral entropy combination (SEEC): every
probabilistic step except static key generation draws its coins from a
function that mixes a long-term secret into fresh randomness. Its Table 2
says that without SEEC some confidentiality goals of pqXK are reached later
in the handshake and some rows are dropped. The paper leaves the concrete
method to the implementer.

This repository recommends SEEC and does not require it. It is local and
changes nothing on the wire, and a peer cannot tell whether it is used. The
`Machine` takes its randomness as an `io.Reader`, and `SEECReader` is one
such reader. For each read it draws 32 fresh bytes `r` and returns
`HKDF-SHA256(salt = seec_key, ikm = r, info = "pq-bolt-noise seec")`, which
can expand up to 8,160 bytes per call (`ErrSEECRead` otherwise). The
construction is argued in a comment in `seec.go` and is not proven. The long-term
key must be used for nothing else. `TestSEECReader` tests the reader's behavior; it does
not test the argument.
