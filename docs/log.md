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

## [2026-12-07] change | Bring the docs to the wiki layout

Added the layers pq-sphinx has: `docs/index.md` as the catalog, four more
pointers in `docs/raw/` (BOLT 8, the Noise framework, Delving Bitcoin 3338,
and pq-sphinx's `kem` package), and `docs/wiki/` with an overview, the open
questions, eight concept pages, five source pages and three implementation
pages. `AGENTS.md` gained "The wiki" section with the frontmatter, the link
rules and the ingest, query and lint workflows, and its layout block was
updated. `scripts/doc_check.sh` now also fails on a wiki page without
frontmatter or without an inbound link, besides one missing from the index.
No existing document, spec, ADR or code was changed in meaning. The raw
pointers record only what the existing documents say was read; where they do
not say, the pointer says it is unclear.

## [2026-12-07] lint | First wiki lint pass

Ran `make check`, `make sizes` and the extended doc check; all pass. Checked
the new pages against the spec, the design draft, the ADR, the handoff and the
README. Found four stale or inconsistent statements, recorded in
`docs/wiki/open-questions.md` and not edited in place: `docs/next.md` says
nothing is committed though four commits exist; `docs/design.md` says P-521 is
"being added" though it is implemented; the design draft's recommendations on
one key and the URI read as decisions beside an ADR and handoff that leave
them open; and four rapid `.fail` files from an earlier version of
`TestBitFlipProperty` are committed under `testdata/rapid/`. Confirmed that
the doc check fails on a page with missing frontmatter, one missing from the
index, and one with no inbound link, using throwaway pages that were removed.

## [2026-12-07] change | Expand the README

Added to `README.md` a "Why" section on what BOLT 8's handshake loses to a
quantum attacker and why pqXK was chosen over XK with the hybrid forward
secrecy extension, a section on the fourth act, a siblings section, a layout
tree, the link to the open questions and the GitHub issues, and a note that
the ProVerif results were not rerun. Reran `make check`, `make sizes` and
`make fuzz`; every number in the README matches their output. No spec, ADR or
code changed. Left unedited and noted in the report: `docs/next.md` still
names `fe3be1b` as the head and describes the wiki layer as uncommitted.
