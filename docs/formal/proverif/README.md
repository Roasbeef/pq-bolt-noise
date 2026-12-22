# ProVerif model of X1Kmlkem

A symbolic (Dolev-Yao) model of the handshake in
[the spec](../../spec/pq-transport.md), with the BOLT 8 framing: version
bytes, a tag per act, the four acts, the split, and one length-prefixed
transport message each way.

A result here is a statement about an abstraction in which the KEM, the
hashes, HKDF and the AEAD are ideal primitives and messages are terms, not
bytes. It is not a proof that the protocol is secure, it says nothing about
a quantum attacker or about ML-KEM, and it does not cover the Go code.

## Running

```bash
make proverif
```

That runs `run.sh`, which checks eight variants side by side and compares
each one's `RESULT` lines with the file of the same name in `expected/`.
On the development machine it took 49 seconds of wall time (256 seconds of
CPU) on 2026-12-07, with ProVerif 2.05 from the opam switch `pq-formal`.
`make check` does not run it. `run.sh --update` rewrites the expected
files; they are the claims this page makes, so read the diff.

## Files

| File | Contents |
|---|---|
| `prims.pvl` | Types, the hash, HKDF as two one-way functions per use, the AEAD with nonces and associated data, the transport frame. |
| `kem-implicit.pvl` | A KEM that returns an unrelated secret for a ciphertext it did not expect, as ML-KEM does. |
| `kem-explicit.pvl` | A KEM that fails on such a ciphertext, as a Diffie-Hellman KEM does on an invalid point. |
| `spec.pvl` | The five points a broken variant may change, as specified. |
| `broken-*.pvl` | The same with one point changed on purpose. |
| `proto.pvl` | The initiator and the responder, act by act, and the events. |
| `pqxk.pv` | The trace queries and the process. |
| `hiding.pv` | The identity hiding equivalence. |
| `run.sh`, `expected/` | The runner and the results it checks against. |

A variant is `prims.pvl`, a KEM library, a protocol library and
`proto.pvl`, loaded with `-lib` in that order, then a model.

## What is modelled

In `pqxk.pv` there is one honest responder key `skR` and one honest
initiator key `skI`, both public keys published. Any number of responder
sessions answer anyone. Any number of initiator sessions run with `skI`,
each connecting to a responder key the attacker chooses, honest or its own.
The attacker controls the network and may run either role under keys of its
own. After all sessions, in phase 1, the attacker is given both static
private keys. The initiator's ephemeral keys are never revealed.

The responder sends its first transport message in the flight of act four
and then waits for the initiator's. The initiator sends its first message
after act four.

| Property | Query | Result, both KEM libraries |
|---|---|---|
| Responder authentication after act two | `inj-event(IAccR(pk(skR), h)) ==> inj-event(RAct2(pk(skR), h))`, with `h` the handshake hash after act two | true |
| Initiator authentication when the responder reads the first transport message | `inj-event(RAccI(pk(skI), pk(skR), h)) ==> inj-event(ISend(pk(skI), pk(skR), h))`, with `h` the final handshake hash | true |
| Secrecy of the initiator's message to the honest responder | `event(SentI(pk(skR), m)) && attacker(m)` in phase 0 | true (cannot happen) |
| Secrecy of the responder's message to a peer claiming the honest initiator's key | `event(SentR(pk(skI), h, m)) && attacker(m)` in phase 0 | true |
| Forward secrecy of the initiator's message | the same, in phase 1 | true |
| Forward secrecy of the responder's message, in a session where it authenticated the initiator | `event(SentR(pk(skI), h, m)) && event(RAccI(pk(skI), pk(skR), h)) && attacker(m)` in phase 1 | true |
| Forward secrecy of the responder's message without that condition | `event(SentR(pk(skI), h, m)) && attacker(m)` in phase 1 | false, expected |
| Identity hiding of the initiator (`hiding.pv`) | observational equivalence | true |

Secrecy of the transport keys is checked through the messages they
encrypt: a fresh message under each key. ProVerif's `true` for a query of
the form `not (event(...) && attacker(m))` means the attacker never learns
such an `m`.

The false forward-secrecy query is a finding, not a defect of the model. An
attacker that runs the initiator's side itself, claiming the honest
initiator's key in act three, receives the responder's first message
encrypted under keys that depend on the act four secret, which only `skI`
decapsulates. Once it is given `skI` in phase 1 it reads that message. The
spec's [Authentication](../../spec/pq-transport.md#authentication) section
limits what the responder may send before it has authenticated the
initiator for this reason.

`hiding.pv` runs one initiator session whose key is `skI1` on one side and
`skI2` on the other, beside any number of open sessions of both, against
the honest responder, which answers anyone. Both public keys are known to
the attacker. ProVerif proves the two sides observationally equivalent:
an active attacker cannot tell which of two known initiators connected.
The attacker does not hold `skR` in this model, and no phase gives it.

The remaining queries are sanity checks, each expected to come out false,
which is how ProVerif reports that something can happen: the initiator does
accept the honest responder, the responder does accept the honest
initiator, and a message the initiator sends to a responder key of the
attacker's choosing is learned. Without them a model in which nothing runs,
or in which secrecy held for the wrong reason, would pass.

## Broken variants

Each changes one thing, and ProVerif has to report the matching property as
false. A model that still proved it would be too abstract to trust.

| Variant | What is changed | What becomes false or unprovable |
|---|---|---|
| `broken-no-tag2` | The initiator does not check act two's tag. | Responder authentication. |
| `broken-no-skem4` | Act four's secret is not mixed into the chaining key, which has the same effect as leaving act four out. | Initiator authentication, and the secrecy and forward secrecy of the responder's message. |
| `broken-accept-act3` | The responder accepts the initiator once act three is processed. | Initiator authentication. |
| `hiding-broken-clear-static` | Act three carries the initiator's static key in the clear. | Identity hiding: "Observational equivalence cannot be proved". |

In `broken-accept-act3` the responder sends no transport message, so the
query about its message holds vacuously there. Nothing else changes in any
variant. The exact lines are in `expected/`.

A variant that leaves act one's static secret out of the chaining key, the
example the plan suggested, was tried for the trace queries and for the
equivalence. Neither finished in ten minutes; in that variant a handshake
key becomes public, and pq-sphinx's model hit the same kind of
non-termination. It was dropped in favour of `broken-no-tag2` and
`hiding-broken-clear-static`.

## What is abstracted, and what that costs

**The primitives are ideal.** One ciphertext decapsulates to one secret,
the hash and HKDF outputs are unrelated to each other, and nobody forges
an AEAD ciphertext. The real requirements (IND-CCA, a PRF, an AEAD) are
what make these abstractions reasonable, and nothing here checks them.

**One message each way.** Key rotation and later messages are not
modelled. The framing is the encrypted length and the encrypted body under
nonces 0 and 1.

**No compromise during a session.** Static keys are revealed only after
every session (phase 1). Ephemeral keys and randomness are never revealed,
so SEEC and the bad-randomness cases of Post Quantum Noise's analysis are
outside the model.

**One honest key per role, plus two initiators in the equivalence.** The
model does not share a static key between this protocol and pq-sphinx's
onion. The joint model in [shared-key](shared-key/README.md) does, and
runs both protocols under one key; it finds no attack symbolically. ADR-004
keeps the keys separate, so the protocol does not depend on it.

**Identity hiding is against an attacker without `skR`.** An attacker that
holds the responder's static key can decrypt act three, as in BOLT 8.
