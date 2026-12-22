# Agent guide for pq-bolt-noise

pq-bolt-noise is the BOLT 8 transport handshake with its three
Diffie-Hellman steps replaced by KEM operations: the X1X1psk0+mlkem pattern
of the Noise ML-KEM draft (pqXX in Post Quantum Noise, with a pre-shared
key) in four acts, written against a KEM interface that wraps pq-sphinx's
`kem.Scheme`, so that the KEM can be swapped. This file is the schema for the documentation and
the rules for the code. Read it before changing either. It follows the
conventions of the sibling repository pq-sphinx, including its wiki.

## Start here

`docs/next.md` is the handoff: where the tree is, what was verified and how,
the rulings already made, and what is open. Read it before planning.
Rewrite it when you finish a body of work. `docs/index.md` catalogs
everything else, and `docs/wiki/open-questions.md` lists what is undecided.

## Layout

```text
README.md            Short entry point for humans.
AGENTS.md            This file.
*.go                 Package pqnoise: the handshake and transport machine.
cmd/actsize/         Prints the act size table.
hybrid/              The Noise draft's ML-KEM+P-521 hybrids (ADR-003).
testdata/            Test vectors.
scripts/             The doc check.
docs/
  next.md            The handoff.
  design.md          The design draft and its corrections.
  index.md           Catalog of every document in docs/. Read this first.
  log.md             Append-only record of ingests, queries, lints and changes.
  spec/              The normative wire format.
  formal/proverif/   The ProVerif model, its runner and expected results.
    shared-key/      The joint model with pq-sphinx's onion under one key.
  formal/lean/       The Lean model of the handshake and its vector check.
  formal/easycrypt/  The EasyCrypt proof of initiator key secrecy.
  formal/goose/      The Goose translation of the package and its body proofs.
  formal/vcvio/      The same games in VCVio, with three of its steps proved.
  adr/               Decision records, append-only numbering.
  raw/               Sources, or pointers to them. Read them, never edit.
  wiki/              Pages maintained by the agent.
    overview.md
    open-questions.md
    concepts/          One page per idea or mechanism.
    sources/           One summary page per file in docs/raw/.
    implementation/    Pages about the Go code and the scripts.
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

## The wiki

The docs follow the "LLM wiki" pattern: raw sources that never change, a
wiki of pages the agent that maintains it keeps current, and this schema.
The layout and the rules match pq-sphinx's.

Every wiki page starts with YAML frontmatter:

```yaml
---
title: Short title
type: overview | concept | implementation | source | questions
updated: YYYY-MM-DD
sources: [paths relative to the repo root]
---
```

Pages link to each other with relative markdown links, so they render on
GitHub and in Obsidian alike. Every page has at least one inbound link, and
`docs/index.md` lists all of them. Keep a page to one subject. `make check`
fails on a wiki page with no frontmatter or one missing from
`docs/index.md`.

A new source lands in `docs/raw/` under a dated name, as the file or as a
pointer with notes on what was read and what was not. A pointer never
claims more than the documents record.

**Ingest.** Read the source, write a summary page in `docs/wiki/sources/`,
update every concept page it touches, flag any claim it contradicts, fold
what it changes into the spec, the design or an ADR, update `docs/index.md`,
and append to `docs/log.md`.

**Query.** Read `docs/index.md`, then the pages it points to, then the raw
sources and code where a page is not enough. If the answer is something a
future reader would want, file it as a page or a section and log it.

**Lint.** Check for contradictions between pages, claims the code has made
stale, pages with no inbound link, concepts mentioned without a page, and
broken links. Run `make check` and `make sizes`, since pages quote their
output. Where two documents disagree, do not pick a winner silently: record
it in `docs/wiki/open-questions.md`. Log the pass.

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
is in use. It takes its own `KEM` interface, which `FromScheme` fills from
any pq-sphinx `kem.Scheme`. Scheme code lives in pq-sphinx's `kem` package,
which this module imports and does not copy, and in `hybrid/`, which holds
the Noise ML-KEM draft's hybrids built on pq-sphinx's ML-KEM and libp521.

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
make check     # gofmt, vet, race tests, coverage, doc and wiki check
make fuzz      # the two fuzz targets, 30 seconds each
make sizes     # the act size table
make vectors   # rewrite testdata/vectors.json, deliberately
make proverif  # the ProVerif model (needs ProVerif 2.05)
make proverif-shared-key  # the joint model, about nine minutes
make lean      # the Lean model and its vector check (needs elan)
make easycrypt # the EasyCrypt proof (needs EasyCrypt, Alt-Ergo and Z3)
make goose PERENNIAL=<perennial at 4b18a8f> # the Goose translation and proofs
make vcvio     # the VCVio games (needs VCVio's packages in .lake)
```

None of the formal targets is part of `make check`. Each one's README says
what it proves and what it does not.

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
