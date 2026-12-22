---
title: The ProVerif model
type: implementation
updated: 2026-12-21
sources: [docs/formal/proverif/README.md, docs/formal/proverif/run.sh, docs/formal/proverif/trace.pv, docs/formal/proverif/hiding.pv, docs/formal/proverif/idsecret.pv, docs/formal/proverif/scan.pv, docs/formal/proverif/spec.pvl, docs/formal/proverif/shared-key/README.md, docs/adr/005-connect-by-node-id.md]
---

# The ProVerif model

`docs/formal/proverif/` holds a symbolic model of the [X1X1psk0+mlkem
handshake](../concepts/pqxk-pattern.md) in the spec, with BOLT 8's framing,
the pre-shared key and nonce of act one, one transport message each way,
and the split. It was rewritten on 2026-12-21 when the pattern changed
([ADR-005](../../adr/005-connect-by-node-id.md)); the results of the
`X1Kmlkem` model are in the directory's git history. A result is a statement
about an abstraction in which the KEM, the hashes, HKDF, the transport id
and the AEAD are ideal and messages are terms. It is not a proof that the
protocol is secure, it says nothing about a quantum attacker or ML-KEM, and
it does not cover the Go code. The full account is the directory's
[README](../../formal/proverif/README.md).

## Running it

`make proverif` runs `run.sh`, which checks fifteen variants and compares
each one's `RESULT` lines with the file of the same name in `expected/`.
Each of the four models (`trace.pv`, `hiding.pv`, `idsecret.pv`,
`scan.pv`) runs under a KEM that rejects implicitly and one that rejects
explicitly, and six broken variants run beside them. It needs ProVerif
2.05, found in the opam switch `pq-formal`, through `$PROVERIF`, or on the
path, and is not part of `make check`. The README gives the trace queries
(202 seconds alone) and the equivalence (178 seconds) as the slow variants;
its total wall time was not yet filled in when this page was written, and
the model was not run for this page. `run.sh --update` rewrites the
expected files, which are the claims, so its diff is read. ProVerif names
query variables differently from variant to variant, so a variant is
compared only with its own file.

## What is modelled

The events carry the responder's transport id, since that is all an
initiator starts with. In `trace.pv` the honest keys are published, so the
attacker knows the honest responder's id; initiator sessions connect to an
id the attacker chooses; both static keys are given to the attacker after
every session. `hiding.pv` asks whether an attacker can tell which of two
known initiators connected. `idsecret.pv` asks the same as secrecy of an
initiator key that is never published, which is cheaper and lets broken
variants finish. `scan.pv` models a node that was never announced: neither
its key nor its id is published.

## What it found

Everything that holds is listed on the
[security properties](../concepts/security-properties.md) page: responder
authentication after act four, initiator authentication at its first
transport message, secrecy and forward secrecy of a message each way,
identity hiding of the initiator, and, for an unannounced responder, that its
key never reaches the attacker and it answers only real acts one. Two
queries are false, as expected. Act two alone does not authenticate the
responder, since anyone who knows its public key can send act two with it.
And the responder's message in the act four flight is not forward-secret
against an attacker who claimed the initiator's key and later obtains it;
the spec's Authentication section limits that flight in response.

The broken variants each fail the matching property:

| Variant | Change | What fails |
|---|---|---|
| `broken-no-idcheck` | No check of act two's key against the id | Responder authentication, and secrecy and forward secrecy of the initiator's message |
| `idsecret-broken-no-idcheck` | The same, in `idsecret.pv` | The initiator's key reaches the attacker |
| `broken-accept-act3` | The responder accepts the initiator after act three | Initiator authentication |
| `hiding-broken-clear-static` | Act three's static key in the clear | Identity hiding cannot be proved |
| `idsecret-broken-clear-static` | The same, in `idsecret.pv` | The initiator's key reaches the attacker |
| `scan-broken-no-psk` | No pre-shared key, as in plain `X1X1mlkem` | The unannounced responder's key reaches the attacker, and it answers acts one the attacker made |

A fifteenth variant, `reach-implicit` (`reach.pv`), is not a broken model. It
checks that the act-two query compares hashes from the same point of the
handshake, so a revert of that fix changes its expected results.

Three further variants were tried and dropped because they did not finish
in ten minutes; the README lists them.

## Limits

One message each way, so rotation is not modelled. Static keys are revealed
only after every session, and ephemeral keys and randomness never, so SEEC
is outside the model. One honest key per role, plus two initiators in the
equivalence. Identity hiding holds against an attacker without the
responder's static key. The transport id is a free one-way function, so the
passive watcher's test of a recorded act one against every known id, a
guessing attack on a public value, is not asked about.

A separate joint model,
[docs/formal/proverif/shared-key](../../formal/proverif/shared-key/README.md),
shares one static KEM key with the onion. It models draft 0's `X1Kmlkem` and
stays on it on purpose; its README says why.
