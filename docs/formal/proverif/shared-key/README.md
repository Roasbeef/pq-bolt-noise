# One static KEM key for the handshake and the onion

A symbolic (Dolev-Yao) model in which each node has one static KEM key pair
and uses it both as its static key in the X1Kmlkem handshake, this
repository's pattern until 2026-12-21, and as its hop key in pq-sphinx's
onion. Both protocols run in parallel with
an unbounded number of sessions of each. It was built to answer whether one
static KEM key could serve both, as far as a symbolic model can. The owner
has since ruled for two separate keys
([ADR-004](../../../adr/004-mandatory-hybrid-separate-keys.md)), so this
model analyses a configuration the protocol does not use; it is kept for the
record and as evidence for anyone weighing key sharing again.

**It models the old pattern.** When the handshake became `X1X1psk0+mlkem`
([ADR-005](../../../adr/005-connect-by-node-id.md)), this model was not
ported. Its handshake libraries are copies, in `x1kmlkem/`, of the
X1Kmlkem libraries as they were at commit e1c1473, so the results below
are still true of what it models and say nothing about the new pattern.
Porting it is more than renaming: the `nosep` variants make the onion's
keys collide with the handshake's first static-key MixKey, which in
X1Kmlkem has the constant salt SHA-256 of the protocol name. In the new
pattern the first static-key secret is mixed in act three, under a
chaining key that depends on the ephemeral exchange, so that collision
would have to be restated before it means anything.

A result here is a statement about an abstraction in which the KEM, the
hashes, HKDF, HMAC, the AEAD and the stream cipher are ideal and messages
are terms, not bytes. It is not a proof that sharing the key is secure. The
computational question is set out at the end.

## Running

```bash
make proverif-shared-key
```

That runs `run.sh`, which checks ten variants side by side and compares
each one's `RESULT` lines with the file of the same name in `expected/`.
On the development machine, with other jobs running, `make
proverif-shared-key` took 554 seconds of wall time (2,166 seconds of user
CPU) on 2026-12-08 and every variant matched, with ProVerif 2.05 from the
opam switch `pq-formal`. `make check` does not run it. `run.sh --update`
rewrites the expected files; they are the claims this page makes, so read
the diff. `run.sh name ...` runs only the named variants, and `PV_OUT=dir`
keeps the logs. After the handshake libraries were pinned in `x1kmlkem/`, a
run on 2026-12-21, beside other proof jobs, took 1,076.74 seconds of wall
time (3,314.57 seconds of user CPU), and every variant matched.

## How the real design separates the two key schedules

Both protocols feed a KEM shared secret into HMAC-SHA256, under different
HMAC keys. pq-sphinx derives each onion key as HMAC-SHA256 keyed by a short
ASCII label (`rho`, `mu`, `um`, `ammag`, `replay`) over the secret
(`deriveKey` in pq-sphinx's `crypto.go`). This handshake's MixKey is HKDF
with the chaining key as salt (`mixKey` in `cipher.go`), and HKDF's extract
step is HMAC-SHA256 keyed by that salt; for act one the salt is SHA-256 of
the protocol name, and for act four it is a chaining key that already
depends on act one's and act two's secrets. So the separation exists, and
it comes from the HMAC key, not from an explicit label shared by both
specifications. Read from the code; it is not something this model checks.
For the two to collide, SHA-256 of a protocol name would have to equal a
label padded with zeros, which is a preimage.

The model expresses this by making each onion derivation its own one-way
function, unrelated to the handshake's `hkck` and `hkk` (`kdf-sep.pvl`).

## What is modelled

| Node | Handshake role | Onion role | Key |
|---|---|---|---|
| A | Responder, answering anyone | Hop, processing any packet under any associated data | `skA` |
| B | Initiator, connecting to any responder key the adversary names | Hop, likewise | `skB` |

Honest origin nodes build onions through A in the arrangements of
pq-sphinx's model: A at each position of routes of one, two and three hops
with a secret payload, plus routes on which the adversary picks every key
and payload, A's and B's included. The adversary controls the network,
holds every other key, and may hand any ciphertext from either protocol to
either node in any role: an onion ciphertext as act one to A, an act one
ciphertext to A's hop, an onion ciphertext as act four to B, and so on.

The handshake part is this directory's parent model unchanged: `prims.pvl`,
`kem-implicit.pvl` or `kem-explicit.pvl`, `spec.pvl` and `proto.pvl` are
loaded from `..`. The onion part, `sphinx.pvl`, is pq-sphinx's trace model
(`docs/formal/proverif/` on its `fv-round` branch, last changed in
`f9e8903`) ported onto these primitives. The port changes types only: a
public key and a secret are bitstrings, the version constant is the
handshake's `ver`, the onion's frame constructor is renamed `oframe`, and
the hop takes its key as a parameter.

`joint.pv` asks every property while the static keys are secret.
`joint-fs.pv` asks the handshake's forward secrecy, for which the keys are
given to the adversary after all sessions (phase 1). They are separate
because with the keys revealed, ProVerif did not finish on the onion's
three-hop routes: a test with the handshake, both hops and one three-hop
arrangement was stopped after 170 seconds, still saturating, while the
same with all one- and two-hop arrangements finished in 58 seconds.
pq-sphinx's own README reports the same kind of non-termination when a
stream key is public. So `joint-fs.pv` keeps only the one- and two-hop
routes. The onion makes no claim once a hop's key is known, so it asks no
onion query.

## Results for the real design

Every line below is what `expected/spec-implicit.txt`,
`expected/spec-explicit.txt`, `expected/fs-spec-implicit.txt` and
`expected/fs-spec-explicit.txt` hold. Both KEM libraries give the same
results, and they are the results each protocol's own model gives on its
own.

| Protocol | Property | Result |
|---|---|---|
| Handshake | Responder authentication, injective | true |
| Handshake | Initiator authentication, injective | true |
| Handshake | Secrecy of the initiator's and the responder's first messages | true (2 queries) |
| Handshake | Forward secrecy of the initiator's message, and of the responder's in a session where it authenticated the initiator | true (2 queries) |
| Handshake | Forward secrecy of the responder's message without that condition | false, expected, as in the parent model |
| Onion | P4 integrity: what a hop accepts under a secret an origin built is what was built | true |
| Onion | P4: a packet A accepts was built for A by an origin, or by whoever knows the encapsulation randomness | true |
| Onion | P4: no hop accepts under a rejection secret | true |
| Onion | P5 payload secrecy, A at each of six positions | true (6 queries) |
| Onion | P8 replay safety, given the replay log | true |
| Onion | P10 failure attribution | true |
| Both | Sanity checks: every handshake role completes, every route shape reaches A, A forwards and is attributed failures, messages to adversary keys are learned | false, expected (22 queries) |

The second P4 query is the one where a handshake ciphertext accepted by a
hop would show. An honest party's encapsulation randomness is never given
to the adversary and no origin built a frame under its secret, so a hop
that accepted a packet under the secret of B's act one or A's act four
would falsify it. The handshake's two authentication queries are where an
onion ciphertext accepted as act one or act four would show.

## Can one protocol serve as a decapsulation oracle for the other?

Not in this model. Each protocol, after decapsulating a ciphertext someone
else chose, checks something only a holder of the secret could have made
before it emits anything derived from that secret. The hop checks the
packet HMAC under `mu` before it decrypts or answers. The responder checks
act one's tag under `k1`. The initiator checks act four's tag under `k3`.
A ciphertext lifted from the other protocol fails that check, and the node
stops without output. That is why the results above hold, and it is also
why removing the key separation alone changes nothing (next section). It is
an argument about the model's structure, read from the processes; the
queries are what ProVerif checked.

## Broken variants

| Variant | What is changed | Result |
|---|---|---|
| `nosep-implicit`, `fs-nosep-implicit` | No domain separation: the onion's `rho` is the handshake's `k1` and its replay tag is the handshake's `ck1`, for the same secret (`kdf-nosep.pvl`). | Every result is the same as for the real design. |
| `tagleak-implicit`, `fs-tagleak-implicit` | Separation kept, and each node also publishes the replay tag of every ciphertext it decapsulates, before and whatever the HMAC check says (`oracle-tag.pvl`). | Every result is the same as for the real design. |
| `nosep-tagleak-implicit`, `fs-nosep-tagleak-implicit` | Both changes together. | Responder authentication false (injective and non-injective); secrecy and forward secrecy of the initiator's message false. Every onion result unchanged. |

The first row is the variant the plan asked for, and ProVerif finds no
cross-protocol attack in it. The reason is the one in the previous section:
with no oracle, a shared derivation is never exposed, so the symbolic model
cannot tell a separated schedule from an unseparated one. A broken variant
that changes nothing would not show that the joint model can find a
cross-protocol attack at all, so the last two rows supply one that must.

The replay tag was chosen because neither protocol keeps or authenticates
anything with it: in pq-sphinx's code it is used only as the key of the
replay log (`ReplayTag` in `process.go`). Whether pq-sphinx's specification
asks that it be kept secret was not checked. The second
row shows that publishing it is harmless while the schedules are
separated. The third shows that without separation the same leak breaks the
handshake. ProVerif's derivation for the responder authentication query is
the expected attack: the adversary takes B's act one ciphertext addressed
to A, hands it to A's onion side, receives `hkck(hname, ss1)`, which is the
handshake's chaining key after act one, and with it answers B's act one
itself under a secret of its own, so B accepts act two as A's when A never
sent it. The same keys then let it read B's first transport message. So
the joint model does detect a cross-protocol attack when one exists, and
key separation is what stops this one.

A first version of `kdf-nosep.pvl` mapped all five onion keys onto the
handshake's two act one outputs. That made `um` equal to `mu`, and
ProVerif found P10 false: a packet HMAC passes as a failure tag. That is the
onion's own labels colliding with each other, not a cross-protocol attack,
so the file now collides only `rho` and the replay tag with the handshake.

## What the model cannot say

**Key reuse across different primitives is invisible.** In the model, the
onion's stream cipher and the handshake's AEAD are different function
symbols, so the same key used by both is two unrelated uses. In bytes both
are ChaCha20, and with an unseparated schedule a key shared between the
onion's stream (nonce zero, block zero on) and the handshake's
ChaCha20-Poly1305 (nonce zero, block zero for the Poly1305 key) would share
keystream. The real design does not share keys, so this does not arise,
but the model is not the reason to believe that.

**The computational claim is not made.** Symbolic results say nothing about
an adversary that computes on bits. The computational statement wanted is
joint security under a KEM that is IND-CCA when the adversary has both
decapsulation oracles at once: the hop's, which reveals whether a packet
HMAC verified and, after it does, a forwarded packet and failure replies,
and the handshake's, which reveals whether a tag verified and, after it
does, the next act. Each protocol's own argument assumes IND-CCA with its
own oracle only. Nothing in any of the four repositories proves the joint
statement.

**What each parent model abstracts still applies.** Messages are terms,
there is one message each way after the handshake, no compromise happens
during a session, the onion's stream cipher is non-malleable encryption
with one-layer replacement rules, the replay log is an assumption, and the
onion's lengths, filler and wrap are not modelled.

**Roles are split between the two nodes.** A is only a handshake responder
and B only an initiator. A node that uses one key in both handshake roles
and as a hop is not modelled; that is ordinary Noise key reuse across
roles, which the parent model does not cover either.

**Not covered here.** Initiator identity hiding (the parent's `hiding.pv`)
and the onion's unlinkability games were not rerun with a shared key. The
forward secrecy model has no three-hop routes. Only implicit rejection was
run for the broken variants.

## Files

| File | Contents |
|---|---|
| `kdf-sep.pvl` | The onion's key derivations as specified, each its own function. |
| `kdf-nosep.pvl` | Broken on purpose: `rho` and the replay tag are the handshake's act one outputs. |
| `rej-explicit.pvl` | Declares the rejection secret for the explicit KEM, so one query set fits both KEMs. |
| `sphinx.pvl` | pq-sphinx's hop and origins, ported onto this repository's primitives. |
| `oracle-none.pvl`, `oracle-tag.pvl` | No extra output, or the published replay tag. |
| `nodes.pvl` | The two nodes, the keys, and the origin routes. |
| `joint.pv` | The process and every query, with the keys secret. |
| `joint-fs.pv` | The handshake's forward secrecy, with the keys revealed in phase 1. |
| `run.sh`, `expected/` | The runner and the results it checks against. |
