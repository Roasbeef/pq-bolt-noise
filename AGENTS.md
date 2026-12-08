# Agent guide for pq-bolt-noise

pq-bolt-noise is the BOLT 8 transport handshake with its three
Diffie-Hellman steps replaced by KEM operations: the pqXK pattern of Post
Quantum Noise in four acts, written against pq-sphinx's `kem.Scheme` so that
the KEM can be swapped. This file is the schema for the documentation and
the rules for the code. Read it before changing either. It follows the
conventions of the sibling repository pq-sphinx, with a lighter docs
layout.

## Start here

`docs/next.md` is the handoff: where the tree is, what was verified and how,
the rulings already made, and what is open. Read it before planning.
Rewrite it when you finish a body of work.

## Layout

```text
README.md            Short entry point for humans.
AGENTS.md            This file.
*.go                 Package pqnoise: the handshake and transport machine.
cmd/actsize/         Prints the act size table.
testdata/            Test vectors.
scripts/             The doc link check.
docs/
  next.md            The handoff.
  design.md          The design draft and its corrections.
  log.md             Append-only record of ingests, changes and lints.
  spec/              The normative wire format.
  formal/proverif/   The ProVerif model, its runner and expected results.
  adr/               Decision records, append-only numbering.
  raw/               Sources, or pointers to them. Read them, never edit.
```

The Go code and `testdata/vectors.json` are ground truth. A document that
disagrees with them is wrong, unless the code has a bug, in which case fix
the code.

## Documentation rules

Numbers are copied from tool output or from a source, never retyped from
memory. Each claim says how it is known: stated in a source, tested,
measured, or argued in prose. If something was not run, say so. Nothing
about this protocol's security is proven; no page may suggest otherwise. A
ProVerif result is a statement about a symbolic model, and is described as
one.

Prose is plain and direct. No em dashes. Paragraphs over bullet lists, and
tables for anything with more than two columns of facts.

A new source lands in `docs/raw/` under a dated name, as the file or as a
pointer with notes on what was read. Fold what it changes into the spec,
the design or an ADR, and append to `docs/log.md`.

Log entries use this heading so they can be grepped:

```text
## [YYYY-MM-DD] change | Title
```

with `ingest`, `query`, `lint` or `change` as the kind.

## Code rules

Comments are complete sentences ending with a period. Every exported
identifier has a doc comment, and every file's package or type comments
explain why the boundary exists.

The root package must not import a concrete KEM or branch on which scheme
is in use. It takes a `kem.Scheme`. Scheme code lives in pq-sphinx's `kem`
package, which this module imports and does not copy.

The symmetric layer (`cipher.go`, `transport.go`) is BOLT 8's, byte for
byte, and `TestBolt8TransportVectors` holds it to BOLT 8's vectors. Change
it only together with that test's source.

A change to bytes on the wire changes the spec, the code and the vectors
together. `make vectors` is run on purpose, never to make a test pass.

A check that rejects input has a test that fails when the check is removed.
Try the mutation. Where a check cannot be made to fail on its own because a
later check catches the same input, say so in `docs/next.md`.

`make check` passes before anything is called done. `make proverif` is run
when the handshake or the model changes; its expected files are claims, so
read the diff of any `run.sh --update`.

When a change alters a fact a document states (a size, a coverage figure, a
ProVerif result, what is or is not implemented), update the affected pages
and the log in the same change.

No AI tool names or attribution in commits, pull requests or documents.

## Gates

```sh
make check     # gofmt, vet, race tests, coverage, doc links
make fuzz      # the two fuzz targets, 30 seconds each
make sizes     # the act size table
make vectors   # rewrite testdata/vectors.json, deliberately
make proverif  # the ProVerif model (needs ProVerif 2.05)
```

ProVerif lives in the opam switch `pq-formal` on the development machine;
`run.sh` finds it there, or through `$PROVERIF`, or on the path.

## Hazards

- **eprint.iacr.org answers scripted clients with a Cloudflare challenge.**
  The Post Quantum Noise PDF was read from an author's copy instead; see
  `docs/raw/2026-12-07-pq-noise-paper.md`. Do not try to get past the
  challenge.
- **A bit-flip test that samples can miss a short field.** The tags are 16
  bytes in acts of thousands. `TestBitFlipFields` flips the edges of every
  field for that reason; keep it in step when a field is added.
- **ProVerif names its query variables differently from run to run of
  different variants** (`m_1`, `m_3`). Compare a variant only with its own
  expected file.
- **A ProVerif variant in which a handshake key becomes public can saturate
  without end.** pq-sphinx recorded the same. Give a broken variant a
  time limit and design it to break one check, not to publish a key.
