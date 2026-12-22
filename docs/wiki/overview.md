---
title: Overview
type: overview
updated: 2026-12-21
sources: [docs/adr/003-draft-hybrids-packed-p521.md, docs/adr/002-noise-draft-x1kmlkem.md, README.md, docs/design.md, docs/spec/pq-transport.md, docs/adr/001-pqxk-four-acts.md, docs/next.md, params.go, machine.go]
---

# Overview

pq-bolt-noise replaces the three Diffie-Hellman steps of BOLT 8, the
Lightning transport handshake, with KEM operations. BOLT 8 is
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. An attacker who records a handshake
and later solves the discrete logarithm problem reads the whole link. The
fix is the KEM form of XK from Post Quantum Noise, in the version
the Noise ML-KEM draft calls [X1Kmlkem](concepts/pqxk-pattern.md), framed the way BOLT 8 frames XK and
written against a KEM interface that wraps pq-sphinx's `kem.Scheme`, so
that the KEM can be swapped. Its own hybrids follow the draft's format with
packed P-521 points.

## Where it fits in the stack

The stack is four repositories, each replacing one classical piece of
Lightning with a KEM-based one. pq-sphinx does the onion packet of BOLT 4.
This repository does the transport between two nodes. pq-lightning-channels
does channels, and pq-lightning-gossip does gossip, including the signature
analysis that the node identity depends on. This repository imports
pq-sphinx's `kem` package and does not copy it; see
[the pq-sphinx source page](sources/pq-sphinx-kem-package.md). Its
documents mention the other two repositories only as the home of the channel
type and of the signature analysis, so what they contain is not described
here.

## What is built

The package `pqnoise` holds the handshake and transport state machine: four
acts, the split into two transport keys, the length-prefixed framing and key
rotation. See the [code map](implementation/code-map.md). The wire format is
a draft in [the spec](../spec/pq-transport.md). The symmetric layer is
[BOLT 8's, byte for byte](concepts/bolt8-symmetric-layer.md). The new part is
the [four acts](concepts/four-acts-and-initiator-authentication.md), whose
[sizes](concepts/act-sizes.md) run from 4,004 bytes in total for ML-KEM-512
to 47,396 for Kaiburr-6144, against BOLT 8's 166.

## How far it is checked

The tests, the fuzz targets, the vectors and the ProVerif model are
described on the [testing](implementation/testing.md) and
[ProVerif model](implementation/proverif-model.md) pages. Five further
formal pieces sit under `docs/formal/`: a joint ProVerif model with one
static key shared with pq-sphinx's onion, a Lean model that proves
functional statements over abstract primitives and runs the handshake
against the vectors, a [Goose workspace](../formal/goose/README.md) with
Perennial proofs of five Go function bodies, a
[VCVio workspace](../formal/vcvio/README.md) that restates the EasyCrypt
games and proves three of their eight steps, and an EasyCrypt proof of
one property, the secrecy of the initiator's transport keys at acceptance
for one session on each side and classical adversaries. Nothing about the
protocol's security is proven. The ProVerif models are symbolic and treat
every primitive as ideal, and the EasyCrypt result has the scope and
assumptions its README states. The
[security properties](concepts/security-properties.md) page separates what
is argued, what is modelled, what is tested and what is open. No suite or
version byte is assigned, and the package has had no outside review.

## Where to read next

Start with the [X1Kmlkem pattern](concepts/pqxk-pattern.md), then
[initiator authentication](concepts/four-acts-and-initiator-authentication.md).
What is undecided is on [open questions](open-questions.md). The handoff in
[next.md](../next.md) says where the tree stands, and
[the index](../index.md) lists every document.
