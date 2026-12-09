---
title: The ProVerif model
type: implementation
updated: 2026-12-08
sources: [docs/formal/proverif/README.md, docs/formal/proverif/run.sh, docs/formal/proverif/pqxk.pv, docs/formal/proverif/hiding.pv, docs/next.md]
---

# The ProVerif model

`docs/formal/proverif/` holds a symbolic model of the handshake in the spec,
with BOLT 8's framing, one transport message each way, and the split. A
result is a statement about an abstraction in which the KEM, the hashes, HKDF
and the AEAD are ideal and messages are terms. It is not a proof that the
protocol is secure, it says nothing about a quantum attacker or ML-KEM, and
it does not cover the Go code. The full account is the directory's
[README](../../formal/proverif/README.md).

## Running it

`make proverif` runs `run.sh`, which checks eight variants and compares each
one's `RESULT` lines with the file of the same name in `expected/`. It needs
ProVerif 2.05, found in the opam switch `pq-formal`, through `$PROVERIF`, or on
the path. It took 49 seconds of wall time on 2026-12-07, and is not part of
`make check`. `run.sh --update` rewrites the expected files, which are the
claims, so its diff is read. ProVerif names query variables differently from
variant to variant, so a variant is compared only with its own file.

## What it found

Everything that holds is listed on the
[security properties](../concepts/security-properties.md) page. The one
finding is that the responder's message in the act four flight is not
forward-secret against an attacker who claimed the initiator's key and later
obtains it; the spec's Authentication section limits that flight in response.
Four broken variants (skip act two's tag check, leave act four's secret out of
the chaining key, accept the initiator after act three, send act three's key
in the clear) each fail the matching property. A variant that left act one's
static secret out of the chaining key did not terminate in ten minutes and was
replaced. A variant in which a handshake key becomes public can saturate
without end; give a broken variant a time limit and have it break one check.

## Limits

One message each way, so rotation is not modelled. Static keys are revealed
only after every session, and ephemeral keys and randomness never, so SEEC is
outside the model. One honest key per role, and no key shared with the onion. A separate joint model, [docs/formal/proverif/shared-key](../../formal/proverif/shared-key/README.md), shares one static KEM key with the onion.
Identity hiding holds against an attacker without the responder's static key.
