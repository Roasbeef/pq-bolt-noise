# ADR-005: Connect with only the node id: X1X1mlkem with psk0

Date: 2026-12-21. Status: accepted by the owner and implemented the same day:
the spec, the code, the vectors and the ProVerif model are of
`X1X1psk0+mlkem`. The id is the hash of the transport key; see
[Which hash](#which-hash). What the other formal work covers is in each
workspace's README.

This replaces the pattern of
[ADR-002](002-noise-draft-x1kmlkem.md) and reverses the choice in
[ADR-001](001-pqxk-four-acts.md) not to use pqXX. The suite, the framing and
the separate transport key of ADR-001 to ADR-004 stay.

## Context

In `X1Kmlkem` the initiator encapsulates to the responder's static key in act
one, so it needs all 1,250 bytes of it before it connects. A node URI can
carry a hash and not that key. For an announced node the graph supplies the
key. For a node that was never announced nothing does, and every design that
kept act one as it is needed the key passed out of band
([#2](https://github.com/Roasbeef/pq-bolt-noise/issues/2)).

ADR-001 and ADR-002 put aside the pattern in which the responder sends its
key, because the responder would then reveal its identity to anyone who
connects. BOLT 8 does not: a peer that does not know the node's key cannot get
past act one. A pre-shared key answers that objection.

## Decision

1. A node is reached as `transport_id@host:port`, where `transport_id` is
   the 32-byte tagged hash of its static transport key (tag
   `lightning/transport_id`). The initiator needs nothing else, for announced
   and unannounced nodes alike.
2. The pattern is the Noise ML-KEM draft's `X1X1mlkem` with `psk0`, and
   `transport_id` is the pre-shared key:

   ```text
   X1X1psk0+mlkem:
     -> psk, r, e
     <- ekem, s
     -> skem, s
     <- skem
   ```

   `r` is the 16-byte random nonce that the draft puts after every `psk`.
3. The initiator checks the static key it receives in act two against
   `transport_id` before it sends act three, and aborts if the check fails.
   The check is one hash of the key received.
4. How a static key maps to gossip's node id is outside the handshake. A
   `node_announcement` lists the node's transport key, so either side can go
   from the key it authenticated to the node id once the handshake is done.

There is one pattern for every connection. An initiator that already holds the
responder's key from gossip still runs it.

## What each step shows

The pre-shared key is not a secret. Everyone who has the URI, or for an
announced node the graph, knows it. It decides who the responder answers and
authenticates nobody.

| Step | What it shows |
|---|---|
| The act one tag verifies | The initiator knows `transport_id`. Without it the responder sends nothing. |
| The key in act two matches `transport_id` | This is the key the URI names. It does not show that the peer holds the private key: anyone who has seen the key can send it. |
| The act four tag verifies | The peer decapsulated act three, so it holds that private key. The responder is authenticated. |
| The initiator's first transport message decrypts | The initiator holds the private key of the static key it sent in act three. |
| A `node_announcement` lists that key | The key belongs to that node id. This is outside the handshake, and needed only where a node cares which announced node its peer is. |

The check in act two cannot wait for a message after the handshake. An
attacker who knows `transport_id` can answer act one and send a key of its own. The
initiator would encrypt its static key to the attacker in act three, and so
tell it who is connecting. The later check would catch the attacker, but only
after that. In the other direction a later check is enough, since the
responder must already hold everything but its own `init` back until that
message.

The ProVerif model checks this: without the act two check, responder
authentication fails and the initiator's static key reaches the attacker
(`broken-no-idcheck` and `idsecret-broken-no-idcheck` in
[docs/formal/proverif](../formal/proverif/README.md)).

## Which hash

The owner chose **the hash of the transport key** on 2026-12-21, after first
leaning the other way.

**The hash of the transport key.** The check is one hash of the key received,
and nothing else is sent. The link from the id to the key is a hash, so no
signature scheme takes part in the handshake, and the handshake's
authentication is as strong as its KEM. The cost is that a new transport key
is a new id: every URI with the old one goes stale, and the id is not
gossip's node id, though the `node_announcement` that carries the key links
the two.

**The hash of the identity keys**, not taken. This is gossip's node id: a
tagged hash of the record that holds the node's P-521 and SHRINCS signing
keys. Act two would also carry, in its payload, the identity record and a
signature by those keys over the transport key. The initiator would check
that the record hashes to the id, and then the signature. The transport key
could then be replaced without changing the id, and one id would name the
node everywhere. It costs:

- **Size.** The record is 119 bytes. The signature field is 134 bytes with
  P-521, 923 hybrid with a stateful SHRINCS signature and 5,911 hybrid with a
  stateless one (computed in pq-lightning-gossip). So act two would grow by
  253, 1,042 or 6,030 bytes, before framing.
- **The signature becomes part of the authentication.** If only P-521 signs
  the transport key, whoever can forge P-521 can put a key of its own under
  the node's id, and the handshake is then no better than P-521 for
  authentication. The signature would have to be hybrid from the start.
- **A signature has no end.** An old transport key whose private half leaks
  still has a valid one, so the signed message would need an expiry or a
  height, and a rule for when a newer one replaces it.

What decided it: the signature is needed only so that the check in act two
can happen before act three, which carries the initiator's static key. With
the transport-key hash that check is a single hash, and a node can still
prove its gossip node id afterwards, outside the handshake. The identity-key
id stays possible later as a URI form that resolves to a transport id
through gossip, without a change to the handshake.

## Consequences

**Size.** For the mandatory suite, by the draft's token rules with this
repository's framing, as `make sizes` prints them:

| | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|
| `X1Kmlkem` | 2,421 | 1,171 | 1,283 | 1,187 | 6,062 |
| `X1X1psk0+mlkem` | 1,283 | 2,437 | 2,453 | 1,187 | 7,360 |

There are still four acts, and each side sends its first message where it does
now.

**The responder is authenticated later**, after act four and not act two. The
initiator sends nothing but act three in between, and act three can be read
only by the holder of the key it checked.

**Act one becomes cheap to refuse.** The responder checks one tag under a key
derived from its own id, where `X1Kmlkem` ran a decapsulation first. This stops a
peer that does not know the id. It does not stop one that does, which for an
announced node is anyone.

**A watcher who knows an id can recognize it.** The act one key comes from
`transport_id` and `r`, and `r` is in the clear. So whoever records act one can
try every id it knows, all of gossip included, and learn which node was
dialed. `X1Kmlkem` does not give a watcher this test. For an announced node
the address already says as much. For an unannounced one the watcher has to
know the id. It matters most when the address does not identify the node, as
with a shared proxy.

**A transport key is a node's address.** Replacing it changes the id, so a
node that rotates its transport key has to republish its URI and announce
the new key. How long a transport key lives is open.

**What was redone.** The spec, the acts, the vectors and the ProVerif model
are of `X1X1psk0+mlkem`. Post Quantum Noise analyzes pqXX, which has the
same tokens. Whether its analysis covers a pre-shared key was not checked,
and the draft has no proof.

## Considered and not done

**The id in the prologue only.** It would bind the id into every tag. But act
one of `X1X1` has no key without `psk0`, so a wrong id would show only when
the initiator reads act two, after the responder has sent its static key.

**`X1Kmlkem` with a local address book.** This was the direction earlier the
same day. It keeps today's handshake, and it cannot make a first connection
to an unannounced node without passing the key out of band.

**`X1Kmlkem` for known nodes and `X1X1` for the rest.** It would save bytes
when the key is known, at the cost of two patterns to specify, test, model and
tell apart on the wire.

**A classical handshake outside and this one inside.** The URI could keep a
33-byte key, but two handshakes would run, with an argument needed for how
they are bound, and what only the outer one hides would rest on the curve
alone.
