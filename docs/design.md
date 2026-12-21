# pq-bolt-noise: design draft

Date: 2026-12-07. Status: draft for the owner to rule on, now implemented.
Nothing here is proven.

The wire format this draft led to is specified in
[spec/pq-transport.md](spec/pq-transport.md), implemented in the package at
the repository root, and recorded as a decision in
[ADR-001](adr/001-pqxk-four-acts.md). Where this draft and the spec differ,
the spec is right. The draft was revised on 2026-12-07 after Post Quantum
Noise was read; [Corrections](#corrections-after-reading-the-paper) lists
what changed. On 2026-12-21 the order of act one's two fields was swapped to
`e, skem` and the pattern renamed X1Kmlkem
([ADR-002](adr/002-noise-draft-x1kmlkem.md)); this draft keeps the paper's name
and order.

This is the transport companion to
[pq-sphinx](https://github.com/Roasbeef/pq-sphinx). pq-sphinx replaces the
key blinding in the BOLT 4 onion with one KEM ciphertext per hop. This
repository does the same job for [BOLT 8](https://github.com/lightning/bolts/blob/master/08-transport.md):
the handshake that sets up the encrypted link between two nodes. The plan is
the same as there. Keep everything from the BOLT that still works, replace
the Diffie-Hellman steps with KEM operations, and write the code against an
interface so that the KEM can be swapped.

How each claim below is known is stated next to it. The first version of
this draft marked claims about the paper as "recalled", from memory. Each of
them has since been checked against the paper; the notes are in
[raw/2026-12-07-pq-noise-paper.md](raw/2026-12-07-pq-noise-paper.md).

## What BOLT 8 does today

BOLT 8 is `Noise_XK_secp256k1_ChaChaPoly_SHA256`. The initiator knows the
responder's static key in advance (that is the K), and sends its own static
key encrypted in the third message (that is the X). Three Diffie-Hellman
results are mixed into the chaining key: `es` in act one, `ee` in act two,
and `se` in act three. The acts are 50, 50 and 66 bytes. After act three
both sides hold two ChaCha20-Poly1305 keys, and each key is rotated after
1,000 messages. All of this is stated in BOLT 8.

Everything after the handshake is symmetric: ChaCha20-Poly1305 with 256-bit
keys, SHA-256, HKDF. None of it rests on a discrete logarithm, so none of
it changes.

The three Diffie-Hellman steps are what has to go. An attacker that records
a handshake today and later gets the two nodes' secp256k1 static keys, or
solves the discrete logarithm for the ephemeral keys, recovers the
transport keys and every message on the link.

## The pattern: pqXK

A KEM is not a drop-in for Diffie-Hellman. With DH, either side can combine
its private key with the other's public key. With a KEM, only the side that
knows the public key can encapsulate, and only the key's owner can
decapsulate. So each DH token becomes a ciphertext that travels in one
direction.

Post Quantum Noise (Angel, Dowling, Hülsing, Schwabe and Weber,
[eprint 2022/539](https://eprint.iacr.org/2022/539)) works out the KEM form
of each Noise pattern. The KEM form of XK is, as Figure 2 of the paper
gives it:

```text
pqXK:
  <- s                 (known in advance)
  ...
  -> skem, e           act one
  <- ekem              act two
  -> s                 act three
  <- skem              act four
```

`skem` is a ciphertext encapsulated to the receiver's static key. `ekem` is
a ciphertext encapsulated to the receiver's ephemeral key. `e` and `s` are
KEM public keys.

The mapping from BOLT 8 is one for one, with a single structural change.
`es` becomes the initiator's `skem` in act one. `ee` becomes the responder's
`ekem` in act two. `se` is the problem: it authenticates the initiator, and
with a KEM the responder can only encapsulate to the initiator's static key
after it has learned that key in act three. So there is a fourth act, sent
by the responder.

```mermaid
sequenceDiagram
    participant I as Initiator
    participant R as Responder
    Note over I: knows R's static KEM key
    I->>R: Act 1: version, ct to R static, ephemeral pk, tag
    Note over R: Decapsulate with static key. Proves nothing about I yet.
    R->>I: Act 2: version, ct to I ephemeral, tag
    Note over I: R is authenticated: only R could have decapsulated act 1.
    I->>R: Act 3: version, encrypted static pk of I, tag
    R->>I: Act 4: version, ct to I static (encrypted), tag
    Note over I,R: I is authenticated once it uses the act 4 secret.
    Note over I,R: Split into send and receive keys, as in BOLT 8.
```

### What the fourth act costs

The initiator does not have to wait for act four before it sends. The
responder can send act four and its `init` message back to back, and the
initiator can send act three and then wait. What changes is when the
responder may trust the initiator: only after it has received a message
encrypted under keys that include the act four secret. In the diagram's
terms, the first transport message from the initiator plays the role that
the act three tag plays in BOLT 8.

Two ways to arrange this were offered to the owner. The spec takes both
at once: the state machine has four explicit acts, and the responder may
send act four and its `init` in one flight.

1. **Four explicit acts.** The handshake is done when the initiator has
   processed act four. Simple to specify and to model. One more half round
   trip before `init`.
2. **Act four rides with `init`.** The responder sends act four followed
   at once by its `init`, both in one flight. Same latency as BOLT 8 for the
   responder's first message, and the initiator's `init` follows. This is
   the recommendation. The state machine is the same as option 1; only the
   flushing differs.

### Sizes

With public key size `P` and ciphertext size `C`, and following BOLT 8's
layout of a version byte and a 16-byte tag per act:

| Act | Contents | Bytes | ML-KEM-768 | DHKEM-secp384k1+ML-KEM-768 | Kaiburr-1792 |
|---|---|---:|---:|---:|---:|
| 1 | version, ct, ephemeral pk, tag | 1 + C + P + 16 | 2,289 | 2,385 | 5,809 |
| 2 | version, ct, tag | 1 + C + 16 | 1,105 | 1,153 | 3,089 |
| 3 | version, encrypted static pk, tag | 1 + P + 16 + 16 | 1,217 | 1,265 | 2,753 |
| 4 | version, encrypted ct, tag | 1 + C + 16 + 16 | 1,121 | 1,169 | 3,105 |
| Total | | | 5,732 | 5,972 | 14,756 |

The byte columns were first worked out by hand from the public key and
ciphertext sizes in the pq-sphinx README (1,184 and 1,088 for ML-KEM-768,
1,232 and 1,136 for the secp384k1 hybrid, 2,720 and 3,072 for
Kaiburr-1792). `make sizes` now prints them from the code, and every value
in this table matches its output; the spec has the full table. BOLT 8's total is 166 bytes. The handshake happens once
per connection, so even the largest row is small next to one onion packet.

The act four ciphertext is encrypted, as the table assumes. Post Quantum
Noise encrypts a static-key ciphertext whenever a key is available
(Section 2.1 and Algorithm 1 of the paper). The reason this draft first gave,
that a ciphertext can reveal which public key it was made for unless the
KEM is anonymous, is not stated in the parts of the paper that were read.

## Hybrid, and why not keep the DH

pq-sphinx already has hybrid KEMs: a DHKEM over secp256k1, secp384k1 or
P-521, paired with a lattice KEM through a split-key PRF
combiner, behind the same `kem.Scheme` interface. If the handshake is
written against that interface, a hybrid handshake costs no extra design.
pqXK over a hybrid KEM holds as long as either half of the KEM holds, by
the combiner's argument. That argument is prose in the pq-sphinx spec, not
a proof.

The alternative is the Noise hybrid forward secrecy extension: keep XK over
secp256k1 exactly as it is, and add one ephemeral KEM exchange (`e1`,
`ekem1`). It stays at three acts and changes little. It is not recommended,
for two reasons. It makes confidentiality post-quantum but leaves both
sides' authentication resting on secp256k1 alone. And the base-layer
proposal this work follows
([Delving 3338](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338))
is motivated by doubt about secp256k1 against classical attack, which
makes authentication an immediate concern and not a future one.

## Node identity and keys

Today one secp256k1 key is the node's identity, its transport static key,
its onion key and its gossip signing key. A KEM key cannot sign and a
signature key cannot decapsulate, so that single key splits:

| Role | Key type | Used by |
|---|---|---|
| Identity and gossip | Signature key (see the signature analysis in pq-lightning-gossip) | `node_announcement`, `channel_update`, invoices |
| Transport static | KEM key | this handshake |
| Onion | KEM key | pq-sphinx |

The signature key certifies the KEM keys by signing a `node_announcement`
that carries them.

Open decisions for the owner:

**One KEM key or two.** pq-sphinx's handoff already lists "BOLT 8 key
reuse" as open. One key for both transport and onion saves a public key in
every `node_announcement` (1,184 bytes for ML-KEM-768). The case for it is
that an IND-CCA KEM stays secure when an attacker has a decapsulation
oracle, and the two protocols derive their keys under different labels.
The case against is that this is exactly the kind of cross-protocol claim
that should be modelled before it is relied on. Recommendation: one key,
conditional on adding the transport to the pq-sphinx ProVerif model with
the key shared. That model now exists, as a joint model in this repository
([shared-key](formal/proverif/shared-key/README.md)); it is symbolic, finds
no attack, and leaves the computational question open.

**How an initiator learns the responder's static key.** XK needs it before
act one. From gossip that is free. From a node URI it is not: the URI has
to carry 1,184 bytes or more, where today it carries 33. Three options.
Carry the whole key in the URI (a binary QR code holds 2,953 bytes, so
ML-KEM-768 fits and Kaiburr-1792 at 2,720 barely does). Carry a hash of the
key and fetch the key in the clear first. Or carry a hash and run the pqXX
pattern, where the responder sends its key during the handshake. The last
two give up a property BOLT 8 has today: a responder never reveals its
identity to a peer that does not already know it. Recommendation: full key
in the URI, keep XK only.

**Which suite is mandatory.** Tied to the same open decision in pq-sphinx.
The transport should use the suite the onion uses, so that a node has one
KEM to implement and audit.

## What the KEM must provide

The static-key encapsulations need IND-CCA security, since the same static
key answers many handshakes. The ephemeral key is used once. This draft
first said IND-CPA would do there; the paper's theorems use IND-CCA with a
single decapsulation query (IND-1CCA) for the ephemeral KEM, which IND-CPA
does not give. Using one IND-CCA scheme for both keys satisfies both and
keeps the code and the audit smaller.

ML-KEM rejects implicitly: a bad ciphertext decapsulates to a pseudorandom
secret instead of an error. In this handshake that shows up as a failed tag
on the next act, the same way a bad point does in BOLT 8 after the DH. A
scheme that rejects explicitly must be handled so that both failures look
the same to the peer. pq-sphinx's `kem.Scheme` already requires that every
ciphertext-dependent failure wraps one error, for this reason.

## Code layout

```text
pq-bolt-noise/
  *.go        Package pqnoise: the handshake state machine and the
              transport cipher. Imports no concrete KEM.
  params.go   Params: a version byte and a kem.Scheme. The AEAD and the
              hash are BOLT 8's and are not parameters.
  docs/       Spec, design, formal model, decision records.
  testdata/   Handshake vectors, one set per vector KEM.
```

This is the layout that was built, except that the draft first proposed a
`Suite` with an AEAD constructor and a hash. Those stayed fixed, since the
symmetric layer is BOLT 8's.

The package takes a `kem.Scheme`. The recommendation is to import
`github.com/roasbeef/pq-sphinx/kem` and not to copy it, so that there is one
lattice implementation and one set of known-answer tests. If a third
consumer appears, `kem` moves to its own module. The rule from pq-sphinx
carries over: the handshake package never names a scheme and never
branches on which one is in use.

The deterministic-seed methods of `kem.Scheme` (`DeriveKeyPair`,
`Encapsulate` with a seed) are what make byte-exact handshake vectors
possible, as they did for the onion.

## Verification plan

The same ladder as pq-sphinx, shortest step first:

1. Test vectors for each suite, and a property test that both sides derive
   the same keys and that every flipped bit in every act fails.
2. A ProVerif model of pqXK with the properties BOLT 8 relies on: secrecy
   of transport keys, authentication of the responder after act two,
   authentication of the initiator after act four, and identity hiding for
   the initiator. Post Quantum Noise comes with a computational analysis of
   its patterns; this draft first said symbolic as well, which the paper
   does not have. The model here checks this protocol, with the BOLT 8
   framing, symbolically.
3. The shared-key question above, in a joint model with pq-sphinx's onion.
   This is built as `docs/formal/proverif/shared-key/`, symbolic only.

## Not in scope

Changing the transport cipher, the key rotation, or the message framing.
Padding or traffic analysis defences. Authentication by signature in place
of `skem`: it would cost a hash-based signature of several kilobytes per
connection where a KEM ciphertext does the same job in about one.

## Open questions

- Answered: pqXK was recalled correctly, and static-key ciphertexts are
  encrypted when a key exists. See the corrections below.
- Answered: act four is its own act and may share a flight with `init`.
- One static KEM key or two.
- The node URI format.
- Whether a responder under load needs a cheaper act one. Decapsulation
  cost is tens of microseconds for the lattice sets (pq-sphinx benchmarks),
  so probably not, but act one is 2,289 bytes before anything is
  authenticated.

## Corrections after reading the paper

Made on 2026-12-07, after the paper was read (notes in
[raw/2026-12-07-pq-noise-paper.md](raw/2026-12-07-pq-noise-paper.md)).

| Draft said | The paper says | Status |
|---|---|---|
| pqXK is `-> skem, e`, `<- ekem`, `-> s`, `<- skem` after `<- s` | The same (Figure 2). | Confirmed. |
| Static-key ciphertexts are encrypted when a key exists | The same (Section 2.1, Algorithm 1). Ephemeral-key ciphertexts never are. | Confirmed. |
| The reason is that a ciphertext may reveal its public key | Not stated in the parts read. | Reason withdrawn. |
| IND-CPA would do for the ephemeral key | The theorems use IND-1CCA for the ephemeral KEM. | Corrected above. |
| The paper has symbolic and computational analysis | Computational only, in the parts read. | Corrected above. |
| Nothing on bad randomness | SEEC, a static secret mixed into all randomness (Section 2.2). | Added to the spec as a recommendation. |

The paper's generated pseudocode for pqXK also differs from the Noise
processing rules that this draft and BOLT 8 assume, in how `e`, act three
and the end of act four are handled. The spec keeps the Noise and BOLT 8
rules and lists each difference under "Choices the source does not
settle".
