# Architecture decision records

One file per decision whose consequences outlive the change that made it,
numbered in the order the decisions were taken. Numbers are append-only. An
ADR is amended by a dated addendum inside it, never by a silent edit and
never by renumbering.

Each record has four parts: the context that forced a choice, the decision,
what follows from it, and what was considered and not done.

## Index

- [001](001-pqxk-four-acts.md): the handshake is pqXK in four explicit
  acts over pq-sphinx's `kem.Scheme`, with BOLT 8's symmetric layer kept,
  and not XK with the hybrid forward secrecy extension.
- [002](002-noise-draft-x1kmlkem.md): act one is `e, skem` and the protocol
  name is `Noise_X1Kmlkem_...`, as in the Noise ML-KEM draft. Replaced in
  pattern by 005.
- [003](003-draft-hybrids-packed-p521.md): hybrids follow the Noise ML-KEM
  draft's format with libp521's packed P-521 points, behind a `KEM`
  interface of this repository with byte-slice secrets.
- [004](004-mandatory-hybrid-separate-keys.md): `ML-KEM-768+P521packed` is
  the mandatory suite, and the static transport key is separate from the
  onion key.
- [005](005-connect-by-node-id.md): a node is reached with only its 32-byte
  transport id, the hash of its transport key, by moving to `X1X1mlkem` with
  `psk0`. Implemented.
