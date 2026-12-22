# Index

Every document in `docs/`, one line each, grouped by kind. Start with the
wiki overview. The conventions are in [AGENTS.md](../AGENTS.md), and the
history is in [log.md](log.md).

## Working documents

- [Handoff](next.md): where the tree is, what was verified and how, the rulings, what is open.
- [Design draft](design.md): the reasoning behind the pattern, with a corrections table after the paper was read.
- [Log](log.md): append-only record of ingests, changes and lints.

## Specification and decisions

- [Specification](spec/pq-transport.md): the draft wire format of X1X1psk0+mlkem with BOLT 8 framing (draft 1; draft 0 was X1Kmlkem).
- [ADR index](adr/README.md): how decision records are numbered and amended.
- [ADR-001](adr/001-pqxk-four-acts.md): pqXK in four acts over pq-sphinx's KEM interface; its pattern is replaced by ADR-005.
- [ADR-002](adr/002-noise-draft-x1kmlkem.md): the Noise ML-KEM draft's X1Kmlkem, its order and protocol name; the pattern is replaced by ADR-005.
- [ADR-003](adr/003-draft-hybrids-packed-p521.md): hybrids in the draft's format with libp521's packed P-521 points.
- [ADR-004](adr/004-mandatory-hybrid-separate-keys.md): `ML-KEM-768+P521packed` is mandatory, and the transport key is separate from the onion key.
- [ADR-005](adr/005-connect-by-node-id.md): connect with only a 32-byte transport id, the hash of the transport key, by moving to `X1X1psk0+mlkem`. Accepted and implemented.

## Formal model

- [ProVerif model](formal/proverif/README.md): the model of X1X1psk0+mlkem: what is modelled, the queries, the broken variants, and what is abstracted.
- [Joint ProVerif model with one static key](formal/proverif/shared-key/README.md): the X1Kmlkem handshake and pq-sphinx's onion under one KEM key, symbolic, kept on the old pattern on purpose.
- [Lean model](formal/lean/README.md): functional theorems over abstract primitives and a check against the vectors, built for X1Kmlkem and being ported. No security property.
- [EasyCrypt proof](formal/easycrypt/README.md): initiator key secrecy, computational and classical, built for X1Kmlkem and being ported.
- [Goose workspace](formal/goose/README.md): the Go package translated to Lean by Goose, with Perennial proofs of Go function bodies, built for X1Kmlkem and being ported. Functional, not security.
- [VCVio workspace](formal/vcvio/README.md): the EasyCrypt games restated in Lean with VCVio, built for X1Kmlkem and being ported. Not a proof that the protocol is secure.

## Wiki: start here

- [Overview](wiki/overview.md): what the repository is and how it fits the stack.
- [Open questions](wiki/open-questions.md): owner decisions, verification gaps, and stale statements found in the documents.

## Wiki: concepts

- [The X1X1psk0+mlkem pattern](wiki/concepts/pqxk-pattern.md): the tokens, what the transport id as pre-shared key does, X1Kmlkem of draft 0, and why not the hybrid extension.
- [Four acts and initiator authentication](wiki/concepts/four-acts-and-initiator-authentication.md): what each act carries, who is authenticated when, and what the fourth act costs.
- [Act sizes](wiki/concepts/act-sizes.md): the size formulas and a table from `make sizes`.
- [The BOLT 8 symmetric layer](wiki/concepts/bolt8-symmetric-layer.md): what is kept byte for byte and how that is tested.
- [KEM requirements and suites](wiki/concepts/kem-requirements.md): IND-CCA, hybrids, the protocol name, decapsulation failures.
- [SEEC randomness hardening](wiki/concepts/seec.md): the recommended, local, argued-not-proven reader.
- [Node keys and how a node is reached](wiki/concepts/node-keys-and-discovery.md): the key split, the transport id in a node URI, its link to the node id, and why the transport and onion keys are separate.
- [Security properties](wiki/concepts/security-properties.md): what is argued, modelled, tested, and not checked.

## Wiki: implementation

- [Code map](wiki/implementation/code-map.md): every file, the gates, and what the doc check enforces.
- [Testing](wiki/implementation/testing.md): what each group of tests, the fuzz targets and the vectors establish.
- [The ProVerif model](wiki/implementation/proverif-model.md): how to run it, what it found, its limits.

## Wiki: sources

- [Post Quantum Noise](wiki/sources/pq-noise-paper.md): eprint 2022/539, read from an author's copy. (2026-12-07)
- [BOLT 8](wiki/sources/bolt8-transport.md): the baseline transport, and the vectors used. (2026-12-07)
- [The Noise ML-KEM draft](wiki/sources/noise-mlkem-draft.md): the draft as a whole, its token rules, names and vectors, and where this repository differs. (2026-12-21)
- [The Noise ML-KEM draft, for the pre-shared key](wiki/sources/noise-mlkem-draft-psk.md): X1X1mlkem, the psk modifier and its nonce, and the four X1X1psk0+mlkem vectors. (2026-12-21)
- [Hybrid post-quantum Noise](wiki/sources/confer-hybrid-noise.md): the case for hybrid at every step. (2026-12-21)
- [The Noise Protocol Framework](wiki/sources/noise-framework.md): the processing rules, and what was not checked. (2026-12-07)
- [Delving Bitcoin 3338](wiki/sources/delving-3338-base-layer.md): the base-layer proposal cited as motivation. (2026-12-07)
- [pq-sphinx and its kem package](wiki/sources/pq-sphinx-kem-package.md): the sibling repository this one imports. (2026-12-07)

## Raw sources

Files in `docs/raw/` are never edited once placed.

- [Post Quantum Noise notes](raw/2026-12-07-pq-noise-paper.md): what was read of the paper, and a table of checks against the draft.
- [BOLT 8 pointer](raw/2026-12-07-bolt8-transport.md): the document and the vectors copied from it.
- [Noise ML-KEM draft pointer](raw/2026-12-21-noise-mlkem-draft.md): the document, the commits, and what was taken for X1Kmlkem.
- [Noise ML-KEM draft pointer, for the pre-shared key](raw/2026-12-21-noise-mlkem-draft-psk.md): what was taken for X1X1psk0+mlkem, and what was checked.
- [Hybrid Noise post pointer](raw/2026-12-21-confer-hybrid-noise.md): the document.
- [Noise framework pointer](raw/2026-12-07-noise-framework.md): the document, and what is unclear.
- [Delving 3338 pointer](raw/2026-12-07-delving-3338-base-layer.md): the thread, and what is unclear.
- [pq-sphinx pointer](raw/2026-12-07-pq-sphinx-kem-package.md): the module and the commit it is imported at.
