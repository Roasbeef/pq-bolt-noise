# ProVerif model of X1X1psk0+mlkem

A symbolic (Dolev-Yao) model of the handshake in
[the spec](../../spec/pq-transport.md), with the BOLT 8 framing: version
bytes, the pre-shared key and nonce of act one, a tag per act, the four
acts, the split, and one length-prefixed transport message each way.

A result here is a statement about an abstraction in which the KEM, the
hashes, HKDF and the AEAD are ideal primitives and messages are terms, not
bytes. It is not a proof that the protocol is secure, it says nothing about
a quantum attacker or about ML-KEM, and it does not cover the Go code.

The model was rewritten on 2026-12-21 when the protocol moved from
`X1Kmlkem` to `X1X1psk0+mlkem` ([ADR-005](../../adr/005-connect-by-node-id.md)).
The results of the old model are in this file's history.

## Running

```bash
make proverif
```

That runs `run.sh`, which checks fifteen variants side by side and
compares each one's `RESULT` lines with the file of the same name in
`expected/`. On the development machine, with other proof jobs running, the
fourteen other than `reach-implicit` (which takes about six seconds) took 439.5 seconds of wall time (2,236.75 seconds of user CPU) on
2026-12-21, and every variant matched, with ProVerif 2.05 from the opam
switch `pq-formal`. In an earlier run of eight variants side by side, the
slow ones were the trace queries (202 seconds) and the equivalence (178
seconds), and the rest took under 15 seconds each. `make check` does not
run it. `run.sh --update` rewrites the expected files; they
are the claims this page makes, so read the diff.

## Files

| File | Contents |
|---|---|
| `prims.pvl` | Types, the hash, HKDF as one-way functions per output (two for MixKey, three for MixKeyAndHash), the transport id, the AEAD with nonces and associated data, the transport frame. |
| `kem-implicit.pvl` | A KEM that returns an unrelated secret for a ciphertext it did not expect, as ML-KEM does. |
| `kem-explicit.pvl` | A KEM that fails on such a ciphertext, as a Diffie-Hellman KEM does on an invalid point. |
| `spec.pvl` | The points a broken variant may change, as specified: the pre-shared key, the check of act two's key against the id, the secrets of acts three and four, early acceptance, and how act three carries the initiator's key. |
| `broken-*.pvl` | The same with one point changed on purpose. |
| `proto.pvl` | The initiator and the responder, act by act, and the events. |
| `trace.pv` | Authentication, secrecy and forward secrecy. |
| `hiding.pv` | The identity hiding equivalence. |
| `idsecret.pv` | Identity hiding as secrecy of an unpublished initiator key. |
| `scan.pv` | A responder whose transport id the attacker does not know. |
| `run.sh`, `expected/` | The runner and the results it checks against. |

A variant is `prims.pvl`, a KEM library, a protocol library and
`proto.pvl`, loaded with `-lib` in that order, then a model.

## What is modelled

The events carry the responder's transport id, `tid(pk(skR))`, since that
is all an initiator starts with.

In `trace.pv` there is one honest responder key `skR` and one honest
initiator key `skI`, both public keys published, so the attacker knows the
responder's transport id. Any number of responder sessions answer anyone.
Any number of initiator sessions run with `skI`, each connecting to a
transport id the attacker chooses, honest or its own. The attacker controls
the network and may run either role under keys of its own. After all
sessions, in phase 1, the attacker is given both static private keys. The
initiator's ephemeral keys are never revealed.

The responder sends its first transport message in the flight of act four
and then waits for the initiator's. The initiator sends its first message
after act four.

| Property | Query | Result, both KEM libraries |
|---|---|---|
| Responder authentication after act four | `inj-event(IAccR(tid(pk(skR)), h)) ==> inj-event(RAct4(tid(pk(skR)), h))`, with `h` the handshake hash after act four | true |
| Act two alone authenticates the responder | `event(IAct2(tid(pk(skR)), h)) ==> event(RAct2(tid(pk(skR)), h))` | false, expected |
| Initiator authentication when the responder reads the first transport message | `inj-event(RAccI(pk(skI), tid(pk(skR)), h)) ==> inj-event(ISend(pk(skI), tid(pk(skR)), h))`, with `h` the final handshake hash | true |
| Secrecy of the initiator's message to the honest responder | `event(SentI(tid(pk(skR)), m)) && attacker(m)` in phase 0 | true (cannot happen) |
| Secrecy of the responder's message to a peer claiming the honest initiator's key | `event(SentR(pk(skI), h, m)) && attacker(m)` in phase 0 | true |
| Forward secrecy of the initiator's message | the same, in phase 1 | true |
| Forward secrecy of the responder's message, in a session where it authenticated the initiator | `event(SentR(pk(skI), h, m)) && event(RAccI(pk(skI), tid(pk(skR)), h)) && attacker(m)` in phase 1 | true |
| Forward secrecy of the responder's message without that condition | `event(SentR(pk(skI), h, m)) && attacker(m)` in phase 1 | false, expected |
| Identity hiding of the initiator (`hiding.pv`) | observational equivalence | true |
| Identity hiding as secrecy (`idsecret.pv`) | `attacker(pk(skS))` | true (never learned) |
| The static key of a responder whose id is unknown (`scan.pv`) | `attacker(pk(skR))` | true (never learned) |
| That responder answers only real initiators (`scan.pv`) | `event(RAct2(tid(pk(skR)), h)) ==> event(IAct1(tid(pk(skR)), h))` | true |

Secrecy of the transport keys is checked through the messages they
encrypt: a fresh message under each key. ProVerif's `true` for a query of
the form `not (event(...) && attacker(m))` means the attacker never learns
such an `m`. For `attacker(pk(...))`, `true` means the attacker never
learns that public key.

The two false queries are findings, not defects of the model. Act two
alone authenticates nobody: an attacker who knows the honest responder's
public key sends act two with it, and the initiator continues to act three,
which only the holder of `skR` can read. Both events carry the hash after
act one, so the query asks whether the honest responder answered the act
one this initiator sent; an earlier draft gave `IAct2` the hash after act
two, which no `RAct2` carries, and the query was false for every trace.
`reach.pv`, run as `reach-implicit`, guards that fix: it asks whether the
two events can carry the same hash at all (false, so they can) and whether
`IAct2` carries the initiator's own act one hash (true). Both answers flip
with the old event, which was checked by hand. And
an attacker that runs the
initiator's side itself, claiming the honest initiator's key in act three,
receives the responder's first message encrypted under keys that depend on
the act four secret, which only `skI` decapsulates. Once it is given `skI`
in phase 1 it reads that message. The spec's
[Authentication](../../spec/pq-transport.md#authentication) section
limits what the responder may send before it has authenticated the
initiator for this reason.

`hiding.pv` runs one initiator session whose key is `skI1` on one side and
`skI2` on the other, beside any number of open sessions of both, against
the honest responder, which answers anyone. Both public keys and the
responder's transport id are known to the attacker. ProVerif proves the two
sides observationally equivalent: an active attacker that can answer act
one itself cannot tell which of two known initiators connected. The
attacker does not hold `skR` in this model, and no phase gives it.

`idsecret.pv` asks the same question as secrecy: an initiator whose public
key is never published connects any number of times to the honest
responder, and the attacker, which knows the transport id and can answer
act one itself, never learns that key. It is weaker than the equivalence
but much cheaper, which lets the broken variants that make the equivalence
run without end finish.

`scan.pv` models a node that was never announced: neither the responder's
public key nor its transport id is published, and the honest initiator,
which holds the id, connects any number of times. The attacker may send
the responder anything. The responder's key never reaches the attacker,
although the responder sends it in every act two, and the responder
answers only an act one that an initiator holding the id made. A replayed
act one still counts, so that query is not injective.

The remaining queries are sanity checks, each expected to come out false,
which is how ProVerif reports that something can happen: the initiator does
accept the honest responder, the responder does accept the honest
initiator, a message the initiator sends to a transport id of the
attacker's choosing is learned, and in `scan.pv` the responder does answer.
Without them a model in which nothing runs, or in which secrecy held for
the wrong reason, would pass.

## Broken variants

Each changes one thing, and ProVerif has to report the matching property as
false. A model that still proved it would be too abstract to trust.

| Variant | What is changed | What becomes false or unprovable |
|---|---|---|
| `broken-no-idcheck` | The initiator does not check act two's static key against the transport id. | Responder authentication, and the secrecy and forward secrecy of the initiator's message. |
| `idsecret-broken-no-idcheck` | The same, in `idsecret.pv`. | The initiator's key reaches the attacker. |
| `broken-accept-act3` | The responder accepts the initiator once act three is processed. | Initiator authentication. |
| `hiding-broken-clear-static` | Act three carries the initiator's static key in the clear. | Identity hiding: "Observational equivalence cannot be proved". |
| `idsecret-broken-clear-static` | The same, in `idsecret.pv`. | The initiator's key reaches the attacker. |
| `scan-broken-no-psk` | Act one has no pre-shared key, as in plain `X1X1mlkem`. | The unannounced responder's key reaches the attacker, and it answers acts one the attacker made. |

In `broken-accept-act3` the responder sends no transport message, so the
query about its message holds vacuously there. Nothing else changes in any
variant. The exact lines are in `expected/`.

Three variants were tried and dropped because they did not finish in ten
minutes: leaving act three's secret out of the chaining key (in `trace.pv`
and in `idsecret.pv`), leaving act four's secret out (in `trace.pv`), and
`broken-no-idcheck` under the equivalence of `hiding.pv`. In each a
handshake key becomes public, and ProVerif then runs without end; the
X1Kmlkem model and pq-sphinx's model hit the same kind of non-termination.
`broken-no-idcheck` and `broken-clear-static` under `idsecret.pv` stand in
for the identity hiding cases. That act four's secret is needed for
initiator authentication is shown only by `broken-accept-act3`, which
accepts before it.

## What is abstracted, and what that costs

**The responder accepts the initiator after the whole first message.** The
model emits `RAccI` once both the header and the body of the first
transport message decrypt, while `transport.go` treats the initiator as
authenticated once the header does. Both need the key from act four's
secret, so the result should carry over, but the model checks the stricter
condition, not the code's.

**The primitives are ideal.** One ciphertext decapsulates to one secret,
the hash, HKDF and transport id outputs are unrelated to each other, and
nobody forges an AEAD ciphertext. The real requirements (IND-CCA, a PRF, an
AEAD) are what make these abstractions reasonable, and nothing here checks
them.

**The transport id is a free one-way function.** The attacker can compute
`tid(pk)` for any key it knows, which is how it learns the honest
responder's id in `trace.pv`, and can do nothing else with it. The
passive-watcher weakness of the spec (testing a recorded act one against
every known id) is a guessing attack on a public value, which the model
does not ask about.

**One message each way.** Key rotation and later messages are not
modelled. The framing is the encrypted length and the encrypted body under
nonces 0 and 1.

**No compromise during a session.** Static keys are revealed only after
every session (phase 1). Ephemeral keys and randomness are never revealed,
so SEEC and the bad-randomness cases of Post Quantum Noise's analysis are
outside the model.

**One honest key per role, plus two initiators in the equivalence.** The
model does not share a static key between this protocol and pq-sphinx's
onion. The joint model in [shared-key](shared-key/README.md) does; see its
README for which pattern it models. ADR-004 keeps the keys separate, so the
protocol does not depend on it.

**Identity hiding is against an attacker without `skR`.** An attacker that
holds the responder's static key can decrypt act three, as in BOLT 8.
