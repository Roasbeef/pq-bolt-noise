# Log

Append-only record of ingests, queries, lints and changes. Each entry's
heading has the form `## [YYYY-MM-DD] kind | Title`.

## [2026-12-07] change | First design draft

`docs/design.md` written from memory of Post Quantum Noise, with sizes
worked out by hand from the pq-sphinx README.

## [2026-12-07] ingest | Post Quantum Noise, eprint 2022/539

The eprint PDF answered with a Cloudflare challenge; the author's copy dated
May 19, 2022 was read instead. Pointer and notes in
`docs/raw/2026-12-07-pq-noise-paper.md`. The pattern in the draft was
right. Two claims were wrong (IND-CPA for the ephemeral KEM; a symbolic
analysis in the paper) and one reason was not in the paper; the draft was
corrected and gained a corrections table. The paper's Algorithm 16 departs
from its own prose in three places and has one internal inconsistency;
these went into the spec's "Choices the source does not settle".

## [2026-12-07] change | Spec, implementation, vectors, model

Added `docs/spec/pq-transport.md`, the package `pqnoise` (`params.go`,
`cipher.go`, `machine.go`, `transport.go`, `seec.go`), `cmd/actsize`, the
tests, `testdata/vectors.json` for ML-KEM-768, DHKEM-secp384k1+ML-KEM-768
and DHKEM-P521+ML-KEM-768, two fuzz targets, the ProVerif model under
`docs/formal/proverif/`, ADR-001, `AGENTS.md`, the `Makefile` and the
MIT license copied from pq-sphinx.

The act sizes in the spec and the README are the output of `make sizes`.
They match the draft's hand-computed table in every cell.

The ProVerif model found one property the draft did not state: what the
responder sends in the flight of act four is not forward-secret against an
attacker that impersonated the initiator and later learns the initiator's
static key. The spec's authentication section now limits that flight.

A broken variant that leaves act one's static secret out of the chaining
key did not terminate in ten minutes, for the trace queries or for the
equivalence, and was replaced by variants that skip act two's tag check and
send act three's static key in the clear.

## [2026-12-07] change | Record the owner ruling on learning peer keys

Added a section to `docs/next.md`: peer static keys come from gossip, and
only the node URI case is left open.
