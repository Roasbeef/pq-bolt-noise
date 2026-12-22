# EasyCrypt proof for the X1X1psk0+mlkem handshake, first step

This directory holds a computational, game-based proof about the handshake
of [the spec](../../spec/pq-transport.md), `X1X1psk0+mlkem`, checked by
EasyCrypt. It proves one statement and nothing wider:

> In a game with one initiator session and one responder session, run with
> the Noise ML-KEM draft's hybrid of ML-KEM followed by a Diffie-Hellman
> group, against an adversary that controls the network and holds every
> secret key except the ML-KEM half of the responder's static private key,
> the initiator's transport keys cannot be told from a fresh uniform pair.

The statement is about the keys at the moment the initiator accepts, in a
run where nothing has been encrypted under them. The spec lets the
responder send transport messages in the same flight as act four, so in a
deployment one of these keys may already have encrypted data by then. The
model leaves the responder's split and its transport messages out, and a
key that has encrypted something the adversary saw is no longer
indistinguishable from random in any model. So this result does not by
itself say that those first messages are protected; that is a statement
about the channel, which is not proven here.

The adversary holds the initiator's static and ephemeral private keys, and
the Diffie-Hellman half of the responder's static private key, from the
start. It also knows the responder's transport id, which is public, and so
every value the pre-shared key and the act one nonce put into the key
schedule. With the ephemeral private key it also knows act two's `ekem`
secret. The secrecy proven therefore rests on one thing only: the ML-KEM
secret that the initiator encapsulates to the responder's static key in act
three (`-> skem, s`), after checking the key it received in act two against
the transport id. This is the post-quantum statement. It assumes nothing
about the Diffie-Hellman half, and so it says nothing about what that half
adds. That the hybrid stays secret when ML-KEM is broken is not proven here;
it would need a Diffie-Hellman assumption such as gap or oracle
Diffie-Hellman, and a different proof.

The bound is the IND-CCA advantage of the ML-KEM half, two assumptions on
HKDF, the second-preimage resistance of the transport id, and twice the
ML-KEM half's decapsulation failure probability, each against an explicit
reduction. The statement is about classical adversaries. It says nothing
about authentication, forward secrecy, the responder's keys, more than one
session, or the transport layer. The section
[What is and is not covered](#what-is-and-is-not-covered) lists each.

This is not a proof that the protocol is secure. It is a proof of one
secrecy property of an abstract model of the four acts, under assumptions
about ML-KEM, HKDF and the transport id hash that are themselves not proven
here.

The page has two parts. The first lists where the spec departs from the
Post Quantum Noise paper's pqXX, and for each departure whether it could
matter to a proof. The second describes what was proven.

## Departures of the spec from pqXX

The spec's pattern has the tokens of the paper's pqXX (Figure 2 of the
paper) with the `psk0` modifier added: pqXX is `-> e`, `<- ekem, s`,
`-> skem, s`, `<- skem`, and the spec's act one is `-> psk, r, e`. The
paper's analysis has no pre-shared key. Nothing on this page, and nothing
in the paper as far as it was read, says that the paper's proof covers the
`psk0` modifier, a public pre-shared key, or the nonce `r`. The spec's
security section says the same: nobody has checked whether that analysis
carries over.

The paper's proofs (its Appendix A onward) were not read for this page. The
repository's [notes on the paper](../../raw/2026-12-07-pq-noise-paper.md)
record which parts were read, and the proofs are not among them. The spec
also records that the paper's pseudocode for pqXX (Algorithm 17) has not
been compared with this pattern line by line, and that was not done here
either. So the "pqXX" column below is the pattern's tokens and the paper's
general rules (Section 2.1, Algorithm 1), and the last column is a judgment
about what a proof of that kind has to handle, not a comparison with the
paper's proof. The fourth column says what the lemmas in this directory do
about the point.

| # | Point | Spec | pqXX | In the lemmas here | Could it matter to a proof |
|---|---|---|---|---|---|
| 1 | Pre-shared key | `psk0` with the responder's transport id, a 32-byte tagged hash of its static key, as the key: `MixKeyAndHash(id)` before act one. The id is public. | No pre-shared key. | As the spec. `hkdf3` is abstract and its input `tid pkR` is known to the adversary, so the chaining key after act one is public to it. Nothing is assumed about `hkdf3`. | Yes. A pre-shared key changes the key schedule, and a proof for pqXX does not cover it. Because this one is public, a proof cannot draw any secrecy from it. Its effect on this proof is row 5: every salt before act three is something the adversary can compute. |
| 2 | Nonce `r` | 16 random bytes after the pre-shared key, sent in the clear, then `MixHash(r)` and `MixKey(r)`, as the draft adds after every `psk`. | No such value. | Uniform on 16 bytes, public, through the abstract `hkdfn` and `mixn`. Nothing is assumed about them. | Not for key secrecy: `r` is public. The spec gives it a job elsewhere, keeping act one's tag from repeating under one key and nonce; that concerns authentication and denial of service, which are not modelled. |
| 3 | Act one | `e` in the clear and hashed, then a tag under `temp_k1`. | `-> e` alone, with no key yet to make a tag. | As the spec. The responder checks the tag. The adversary holds the ephemeral private key. | Not for key secrecy. The spec uses the tag to stop a peer that does not know the transport id, which is its enumeration protection, and the tag says nothing about who sent it. |
| 4 | Checking the received static key | MUST match the transport id before act three. | Left to the application, as in Noise. | `HS.i2` goes on only if `tid` of the received key is `tid pkR` and the key parses. The proof pays for this check with a second-preimage term. | Yes. Without it the initiator encapsulates act three to any key the adversary sends, and, as argued below, the statement is false; the mutation below confirms that the proof then fails. The term is second preimage, not collision, resistance, because the responder's key is honestly generated before the adversary runs. |
| 5 | Salt of the first secret key derivation | The act three `skem` secret is mixed in under the chaining key after act two, which the adversary can compute. | The same position in the chain: `skem` in message three, after `ekem` in message two. | A new assumption, `Dual`: HKDF is a PRF keyed by the first 32 bytes of its input keying material, with the salt and the rest of the input as the PRF's input, both chosen by the adversary. | Yes. In draft 0's `X1Kmlkem` the first secret was mixed in under the constant `ck0`, and a PRF assumption at a fixed salt sufficed. Here the salt varies with the adversary's choices, so the assumption must hold for every salt it can produce. See [the assumptions](#the-assumptions). |
| 6 | Acts two to four | A static key, or an `skem` ciphertext, is one AEAD call; an empty payload is a bare tag. `temp_k2` is used at nonces 0 to 2 across acts two and three, `temp_k3` at 0 to 2 across acts three and four, `temp_k4` once. | By Section 2.1 and Algorithm 1, every message part except ephemeral keys is encrypted once a key exists, and `ekem` ciphertexts never are. Algorithm 17's layout was not compared. | As the spec, with the AEAD abstract. | Little, for key secrecy: the property assumes nothing about the AEAD. An authentication proof would need the AEAD to stay secure for each key's three uses at distinct nonces. |
| 7 | End of act four | A tag under `temp_k4`, then `Split`: the transport keys are `HKDF(ck, zero)`. The responder may send transport messages in the same flight as act four. | Not compared. | The tag and the split are as the spec, and are the last level of the key schedule in `Schedule.ec`. The responder's split and anything it sends afterwards are left out. | Yes, to the shape of a proof: the transport keys are one more PRF step away from the last secret. A key indistinguishability statement holds only for a run in which no key has encrypted anything yet, which is the run modelled here. |
| 8 | Version byte | The first byte of every act. Compared with the suite's version and never hashed. | No such byte. | Left out of the model. | Not for one suite: a changed byte only aborts. It could matter once a node speaks more than one version, since the version byte is in neither the protocol name nor `h`. |
| 9 | Transport framing and rotation | BOLT 8's: each message is two AEAD calls, a length and a body, and each key is replaced by `HKDF(ck, k)` every 1000 nonces. | Messages are AEAD ciphertexts under the split keys. | Not modelled. The lemmas stop at the split. | Yes, to a proof of channel security. Rotation is a further PRF chain, and the separately encrypted length is a second ciphertext per message. Neither changes the handshake. |
| 10 | Explicit decapsulation failure | The reader aborts as on a tag failure, and must not continue with a default secret. | Not found in the parts of the paper that were read. | Covered. Decapsulation may return nothing, and the reader then aborts. An invalid Diffie-Hellman point in a hybrid ciphertext is such a failure. | Only if ignored. |
| 11 | Hybrid KEM | The Noise ML-KEM draft's hybrid, as `hybrid/hybrid.go` implements it: the ML-KEM part followed by the Diffie-Hellman part, and the 32-byte ML-KEM secret followed by the Diffie-Hellman value as the shared secret, with no combiner hash. | A single KEM per role, IND-CCA where it matters. | The two halves are separate operators, and the hybrid is built from them as above. The adversary holds the responder's static Diffie-Hellman private key, so the proof uses nothing about that half. | Yes. Concatenation is not an IND-CCA KEM in general: a decapsulation query can reuse the challenge's ML-KEM half with another Diffie-Hellman half and get back a secret that shares the challenge's first 32 bytes. The proof here reduces to the IND-CCA security of the ML-KEM half and moves that reuse into the `Dual` assumption of row 5. |
| 12 | KEMs per role | One KEM for static and ephemeral keys. | Up to three, with IND-CCA for the static ones and IND-1CCA for the ephemeral one. | One hybrid KEM. Only the ML-KEM half of the responder's static key pair is used as a secret. | Not by itself. ADR-004 keeps the transport and onion keys separate; a symbolic model of the shared-key case is in [../proverif/shared-key](../proverif/shared-key/README.md). |
| 13 | SEEC | Recommended, not required, and local. | Every algorithm uses SEEC, and the theorems are stated with it. | Not modelled. Every random value is fresh and uniform. | Yes. The paper's results with SEEC do not apply to an implementation that does not use it. The lemmas here assume good randomness throughout. |
| 14 | Who is authenticated when | The responder by act four, the initiator by its first transport message. | Not compared: the notes on the paper record Table 2's stages for pqXK only. | Not modelled. No lemma here is about authentication. | It is listed because the lemmas here stop before that point. |

Rows 1, 2 and 4 add to pqXX's tokens and rules. Row 5 is in pqXX too, but
draft 0's proof did not face it. Rows 1, 4, 5, 7 and 11 are the ones this
proof had to treat differently from a proof of pqXX, and it handles them
for the one property proven. Rows 9 and 13 are not touched.

## Running

```bash
make easycrypt
```

That runs `run.sh`. For each `.ec` file it:

- checks the file with `easycrypt compile -no-eco`, so nothing comes from EasyCrypt's cache;
- fails the file if it contains `admit` or a global `axiom`;
- compares the statements the file prints with the file of the same name in `expected/`.

The expected files hold the lemmas exactly as EasyCrypt states them,
hypotheses included, so a change that weakens a statement shows up as a
diff. `run.sh --update` rewrites them; read the diff before committing one.
`Secrecy.txt` also holds `ks_bound`, because checking `Secrecy.ec` rechecks
`Schedule.ec`. On 2026-12-21, by `/usr/bin/time -p`, three runs took 28.61,
64.00 and 30.77 seconds of wall time and 23.66, 23.24 and 23.65 seconds of
user time on the development machine, which had a load average of 61.64
during the last of them; the user time is the steadier figure. `make check`
does not run it.

## Files

| File | Lines | Contents |
|---|---:|---|
| `Handshake.ec` | 636 | The primitives, the hybrid KEM, the transport id, the assumption games, and the handshake game `KX`. Definitions only. |
| `Schedule.ec` | 535 | The key schedule from act three on, behind an interface, and the steps that replace it by independent uniform values: `ks_bound`. |
| `Secrecy.ec` | 1419 | The step to a second preimage, the eager encapsulation step, the reduction to the IND-CCA game of the ML-KEM half, and the target lemmas `initiator_key_secrecy_delta` and `initiator_key_secrecy`. |
| `LeakAttack.ec` | 277 | The negative control: `leak_real` and `leak_rand`. |
| `Accept.ec` | 214 | The honest run reaches acceptance: `fwd_accepts`. |
| `run.sh`, `expected/` | | The runner and the statements it checks against. |

## Tool versions

Recorded on 2026-12-21 from `easycrypt config`, `z3 --version`,
`alt-ergo --version` and `why3 --version` in the opam switch `pq-formal`.

| Component | Version |
|---|---|
| EasyCrypt | git hash `r2026.10-27-g95e489c`, opam switch `pq-formal` |
| OCaml | 5.2.1, from EasyCrypt's own warning |
| Why3 | 1.9.0 |
| Alt-Ergo | 2.4.3 |
| Z3 | 5.4.2 |

Each file was also checked with one prover at a time
(`easycrypt compile -no-eco -p Alt-Ergo` and `-p Z3`) on 2026-12-21. With
Alt-Ergo alone `Handshake.ec`, `Schedule.ec`, `LeakAttack.ec` and
`Accept.ec` pass, and `Secrecy.ec` fails at line 753, in
`hs1_i2_eager_ll`. With Z3 alone `Handshake.ec` passes, and four files fail
at an `smt` call: `Schedule.ec` at line 375 in `get3_B`, `Secrecy.ec` at
line 1184 in `kem_upto`, `LeakAttack.ec` at line 198 in `real_true`, and
`Accept.ec` at line 164 in `fwd_true`. Every failure was reproduced with
the file run on its own. So the development needs both provers.

The proofs call an SMT solver on 145 lines by a text count (`grep -cE
'smt|/#'`): 21 in `Schedule.ec`, 103 in `Secrecy.ec`, 7 in `LeakAttack.ec`
and 14 in `Accept.ec`. Those calls close case splits over the oracles'
branches, facts about finite maps and losslessness side conditions. The
count is by text and says nothing more about what each call proves.

## The model

`Handshake.ec` is written from the spec, act by act, from `machine.go` and
`id.go` for the transport id, and its hybrid from `hybrid/hybrid.go`. It
was compared with them by reading. It is not generated from the Go code,
and nothing links it to the Go code mechanically.

**Sizes and types.** Chaining keys, handshake keys, transport keys and the
ML-KEM shared secret are one type, 256-bit words, and every random value in
every game except the nonce is uniform on it. The act one nonce is uniform
on 128-bit words. A hybrid shared secret is a pair of a word and a
Diffie-Hellman value, of an abstract type.

**The KEM is the draft's hybrid, in two halves.** The ML-KEM half is three
operators: a key generation distribution, an encapsulation distribution for
each public key, and a deterministic decapsulation that may fail. The
distributions may be sub-distributions. Nothing is assumed about what
decapsulation returns for a ciphertext nobody encapsulated, so explicit
rejection and ML-KEM's implicit rejection are both covered. The
Diffie-Hellman half is a key generation distribution `dkg`, a function `dh`
from a secret key and a public key to a shared value, and a parse predicate
`dpk_ok`. A hybrid public key is a pair of the two public keys, and a
hybrid ciphertext is a pair of an ML-KEM ciphertext and a fresh
Diffie-Hellman public key. `HK.encaps` encapsulates to the ML-KEM half and
makes a fresh Diffie-Hellman key pair. `hdec` decapsulates the ML-KEM half
and computes `dh` with its own secret key; it fails if either the ML-KEM
half fails or the ephemeral key does not parse. `pk_ok` is whether both
halves of a received public key parse.

**The transport id** is an abstract operator `tid` on hybrid public keys,
standing for the tagged SHA-256 hash of the key's encoding in `id.go`. The
only thing the target lemmas pay for about it is the probability that the
reduction `R` finds a second preimage of an honest key's id, in the game
`SPR`.

**HKDF** is three operators. `hkdf salt ikm` returns two words; its second
argument is `None` for the zero-length input of the final split and `Some`
of a hybrid shared secret otherwise. `hkdf3` is the three-output HKDF of
`MixKeyAndHash` applied to the transport id, and `hkdfn` is `MixKey` applied
to the nonce. `ck0` is the chaining key after initialization, a constant.
Every input of `hkdf3` and `hkdfn` is public, and no lemma assumes anything
about them.

**The hash and the AEAD are abstract, and the target lemmas assume nothing
about them.** `h0` is the handshake hash after initialization, a constant,
and there is one mixing function per kind of data. `seal0` and `open0` are
the AEAD on an empty plaintext, and there is a seal and open pair for a
public key and for a KEM ciphertext. The lemmas hold for any choice of
these functions, including a hash that is constant and an AEAD that hides
and authenticates nothing. That is a fact about the property: the transport
keys depend only on what is mixed into the chaining key, and the act three
ML-KEM secret is enough to hide them. It also shows how little this property
says. Authentication is where the hash and the AEAD do their work, and it
is not proven here.

**Modelling assumptions that are not hypotheses of any lemma.** These are
built into the types and the games, so EasyCrypt does not list them:

- The ML-KEM shared secret is a 32-byte word, and the random key of the IND-CCA game is uniform on such words.
- Decapsulation of either half is a deterministic function of the private key and the ciphertext.
- `dh` is total. In `hybrid/p521.go`, `DH` fails only when the secret key or the public key does not parse; both sides of the model check `dpk_ok` on every key they receive, and an honestly generated secret key is taken to parse.
- Key generation, encapsulation, the nonce and every other sampling use fresh, independent randomness.
- A public key received from the network either parses (`pk_ok`) or does not.
- The transport id is a function of the whole hybrid public key, as `id.go` hashes the key's full encoding.

**Left out of the model.**

- The version byte (row 8 above).
- The last hash update of each side after the act four tag. Nothing reads `h` afterwards.
- The responder's split into transport keys, and every transport message, the responder's first flight included.
- Byte encodings and lengths: acts are tuples of typed values.
- Erasure of the ephemeral private key and of handshake state.
- Decapsulation errors other than rejection of a ciphertext.

### The game

`KX(M, A)` in `Handshake.ec`:

1. Samples the responder's static hybrid key pair, the initiator's static hybrid key pair, the initiator's ephemeral hybrid key pair and the nonce.
2. Runs the initiator's act one: the pre-shared key `tid pkR`, the nonce, the ephemeral public key and the tag.
3. Runs the adversary `A` on the two static public keys, act one, the initiator's static private key, the initiator's ephemeral private key, and the Diffie-Hellman half of the responder's static private key.

The adversary drives both sessions through five oracles, in any order and
with any messages:

| Oracle | What it does |
|---|---|
| `r1` | The responder reads act one and returns act two: an `ekem` ciphertext to the initiator's ephemeral key and its own static key. |
| `r3` | The responder reads act three, decapsulates its `skem` ciphertext, and returns act four: an `skem` ciphertext to the initiator's static key. |
| `i2` | The initiator reads act two, checks the received static key against the transport id, and returns act three. |
| `i4` | The initiator reads act four and says whether it accepted. |
| `test` | Returns the initiator's transport keys if it has accepted. |

Each session is a state machine that runs each step once and stops for good
when a check fails, as the spec's abort does. `M` is the mode: with
`RealKey` the initiator stores the keys it derived, and with `RandKey` it
stores a fresh uniform pair. The adversary's advantage is the difference
between the probabilities that it outputs true in the two modes.

Five things about this game limit what the lemmas say.

- **The responder's transport keys are never given out and never used.** A
  standard key exchange model lets the adversary see the key of any session
  that is not the tested session's partner. This game has no such query.
- **The adversary never gets the ML-KEM half of the responder's static
  private key**, not even after the handshake. So there is no forward
  secrecy statement.
- **The adversary gets the Diffie-Hellman half of the responder's static
  private key, and the initiator's ephemeral private key, from the
  start.** This is more than the spec's threat model gives it, and it is on
  purpose: nothing in the proof then depends on the Diffie-Hellman half or
  on act two, so the statement is the one that survives an adversary that
  can solve discrete logarithms. The price is that the lemmas say nothing
  about the contribution of either.
- **The mode is applied when the initiator accepts**, and `test` returns
  the stored pair. This is the usual test query with the sampling moved
  earlier.
- **The initiator's act one is made before the adversary runs.** A game in
  which the adversary may talk to the responder before asking for act one is
  not the one proven; that the two are equivalent is argued here and not
  checked.

### The assumptions

| Assumption | Game | What it says |
|---|---|---|
| ML-KEM is IND-CCA | The standard library's `IND_CCA_P` from `KeyEncapsulationMechanisms`, cloned over the ML-KEM half alone: one key pair, one challenge ciphertext, a decapsulation oracle that refuses the challenge, and a random key uniform on 256-bit words. | Applied to the ML-KEM half of the responder's static key. Nothing is asked of the hybrid as a whole. |
| `Dual`: HKDF is a PRF keyed by the first 32 bytes of its input keying material, at any salt | `DualGame(DualReal)` against `DualGame(DualIdeal)` in `Handshake.ec`. The real oracle samples a uniform 32-byte key `k` once and answers a query `(s, x)` with `hkdf s (Some (k, x))`. The ideal oracle answers with a random function of `(s, x)`, two uniform words for each new pair. The adversary chooses every salt `s` and every Diffie-Hellman value `x`, and may ask more than once. | HKDF must be a PRF keyed by the ML-KEM secret, with the salt and the rest of the input keying material under the adversary's control. In HMAC-SHA256 the salt is HMAC's key and the input keying material its message, so this asks HMAC to be a PRF keyed by part of its message, for HMAC keys the adversary picks. That is stronger than the dual-PRF property of HMAC in the literature, which keys HMAC by its whole message, and no published result covers this form. This is new with this port. It implies the `Ikm` assumption it replaces, which fixed the salt to the constant `ck0`, since `Ikm` is `Dual` restricted to queries with `s = ck0`; the converse fails in general, since a function can meet `Ikm` and leak its key at another salt. So it is a stronger assumption. |
| HKDF keyed by its salt is a PRF, with several keys | `MuGame(MuReal)` against `MuGame(MuIdeal)` in `Handshake.ec`. Keys are named by an index and sampled on first use. The real oracle answers with HKDF under the named key, the ideal one with a random function of the index and the input. | The multi-user form of PRF security. Unchanged from draft 0's proof. |
| The transport id resists second preimages | `SPR` in `Handshake.ec`: an honest hybrid key pair is made, the finder is given both halves, and wins if it returns a different public key with the same `tid`. | New with this port. Being given the private key does not help against a hash of the public key, and the reduction `R` needs it to run the responder. For SHA-256 this is a standard assumption; it is not proven here. |

Why the old assumption does not suffice. In draft 0 the first secret was
mixed in under `ck0`, a public constant, so a PRF assumption at that one
salt was enough. Here the act three secret is mixed in under the chaining
key after act two, which depends on the transport id, the nonce, and act
two's `ekem` secret, all of which the adversary knows or controls: it can
write act two to the initiator itself, under the responder's public static
key. So each session's salt is a value the adversary can steer, and the
initiator and the responder can mix the same ML-KEM secret in under two
different salts with two different Diffie-Hellman values. The game must
answer both without knowing the secret, which is a PRF keyed by that secret
whose input includes the salt. No step of this proof turns the `Ikm`
assumption into that one, so `Dual` is stated as an assumption of its own.

Why `Dual` takes queries: read off the code, the reduction `CA` asks at
most 5 queries (three for the initiator, in `tk3`, `tk4` and `fin`, and
two for the responder, in `tk3` and `tk4`) at no more than 2 distinct
inputs, the initiator's salt and Diffie-Hellman value and the responder's.
EasyCrypt checks nothing about these counts, and no query bound appears in
the statement.

The multi-key PRF game is this development's own definition; the standard
library has none. A standard hybrid argument bounds an advantage in the
multi-key game by the number of keys times a single-key advantage. By the
counts below that factor is at most 2 for each of `CB` and `CC`. That step
is not mechanized here. Neither is the step from the `Dual` game with 2
distinct inputs to a single-query game.

## What is proven

| Lemma | File | Hypotheses | Bound on the advantage |
|---|---|---|---|
| `initiator_key_secrecy_delta` | `Secrecy.ec` | `A_ll`: the adversary terminates when its oracles do. `enc_ok_ll`: ML-KEM encapsulation to a key that parses always returns. `enc_ll`: ML-KEM encapsulation to an honestly generated key always returns. `dkg_ll`: Diffie-Hellman key generation always returns. | The ten terms below plus `2 * Pr[KEM.Correctness(K) fails]`, where `K` is the ML-KEM half. |
| `initiator_key_secrecy` | `Secrecy.ec` | The four above and `dec_correct`: the ML-KEM half is perfectly correct. | The ten terms below. It is `initiator_key_secrecy_delta` with the correctness term shown to be zero. |
| `ks_bound` | `Schedule.ec` | None. | For any program over the key schedule, the gap between the real schedule and the ideal one is at most one `Dual` term and two `Mu` terms. |
| `leak_real`, `leak_rand` | `LeakAttack.ec` | See [the negative control](#the-negative-control). | An adversary holding the ML-KEM half of the responder's static key has advantage at least `1 - 2^-256`. |
| `fwd_accepts` | `Accept.ec` | See [the negative control](#the-negative-control). | The honest run accepts with probability 1. |

The statement of `initiator_key_secrecy_delta`, as `Secrecy.ec` writes it
inside its section:

```
lemma initiator_key_secrecy_delta &m :
  `|Pr[KX(RealKey, A).main() @ &m : res] - Pr[KX(RandKey, A).main() @ &m : res]|
  <=
  Pr[SPR(R(RealKey, A)).main() @ &m : res]
  + Pr[SPR(R(RandKey, A)).main() @ &m : res]
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RealKey, A)).main(true) @ &m : res]|
  + `|Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(false) @ &m : res]
    - Pr[IND.IND_CCA_P(K, KEM.O_CCA2_Default, B(RandKey, A)).main(true) @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RealKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[DualGame(DualReal, CA(DP(RandKey, A))).main() @ &m : res]
    - Pr[DualGame(DualIdeal, CA(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CB(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CB(DP(RandKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RealKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RealKey, A))).main() @ &m : res]|
  + `|Pr[MuGame(MuReal, CC(DP(RandKey, A))).main() @ &m : res]
    - Pr[MuGame(MuIdeal, CC(DP(RandKey, A))).main() @ &m : res]|
  + 2%r * Pr[KEM.Correctness(K).main() @ &m : !res].
```

Every hypothesis is a premise of the lemma that uses it. There is no global
axiom and no `admit`, and the runner fails if either appears. The lemmas
also carry the usual memory restriction: the adversary `A` cannot read or
write the state of the games or the reductions. The lemmas as EasyCrypt
prints them, with every premise, are in `expected/Secrecy.txt`.

Changes to the statement from draft 0's `X1Kmlkem` proof, read off the
diff of `expected/Secrecy.txt`:

- The `Ikm` terms are replaced by `Dual` terms, against the same reduction name `CA`.
- The two `SPR` terms are new.
- The `Mu` terms for a third level, `CD`, are gone. Only two levels of the chain descend from the protected secret now: the chaining key after act three, and the one after act four.
- `enc_ll` is a new hypothesis of `initiator_key_secrecy_delta`. It is not new to the development: `LeakAttack.ec` and `Accept.ec` already used it. The eager step needs the act three encapsulation to the honest key to terminate, and `enc_ok_ll` does not give that without `mpk_ok_kg`, which the target lemmas do not assume.
- The adversary's memory restriction also excludes `Ev` and `HS1`, the state of the new intermediate games.
- `initiator_key_secrecy` used to be proven on its own, through a lemma `hop_kem` that needed perfect correctness. It is now derived from `initiator_key_secrecy_delta`, so it has that lemma's hypotheses as well as `dec_correct`, and `hop_kem` is gone.

`dkg_ll` is needed because the responder encapsulates inside two oracles,
and a hybrid encapsulation samples a Diffie-Hellman key pair, so the
up-to-bad steps need that sampling to terminate as they need `enc_ok_ll`
for the ML-KEM half.

That memory restriction is on `A` only. The lemma statements do not
themselves stop a reduction from reading its challenger's state. A bound
against such a reduction would be worthless, so the reductions were
inspected, and none does:

| Reduction | Where | What it touches |
|---|---|---|
| `R` | `Secrecy.ec` line 191, with `HS1` at 89 and `Lazy` at 58 | Its two arguments, the game state `HS`, `HS1` and `Ev`, and the stateless `HK`. `SPR` keeps no global state for it to read. |
| `B` | `Secrecy.ec` line 509, with `Body` at 453 and `SO` at 247 | Its three arguments, its own state (`BV`, `KV`, `SO`), the stateless `HK`, and the oracle through `decaps` alone. It never names `KEM.O_CCA2_Default`. |
| `CA` | `Schedule.ec` line 146, with `KSx` at 114 | `KV` and the oracle through `f` alone. It never names `DualReal` or `DualIdeal`. |
| `CB`, `CC` | `Schedule.ec` lines 204 and 267, with `KSb` and `KSc` at 163 and 219 | `KV` and the oracle through `f` alone. They never name `MuReal` or `MuIdeal`. |

For the handshake program `DP(M, A)` that `CA` to `CC` wrap, EasyCrypt did
check this: `ks_bound` is stated for programs that do not touch `KV`,
`DualReal`, `DualIdeal`, `MuReal` or `MuIdeal`, and applying it to
`DP(M, A)` passes that check. `DP` makes the responder's ML-KEM key pair
itself, which is legitimate there: the KEM game is over by that point.

`B` never asks its oracle about the challenge ciphertext. In `SO.r3` the
test ``c.`1 = ct3`` at `Secrecy.ec` line 323 compares only the ML-KEM half
of the received act three ciphertext with the challenge. When they are
equal, whatever Diffie-Hellman half comes with it and under whatever salt,
the responder takes its key derivation from the key schedule at its own
salt and Diffie-Hellman value, which in the `Dual` step is a query to the
`Dual` oracle. The one `decaps` call, at line 345, is in the other branch.

The ten terms, each for `M` in `RealKey` and `RandKey`:

| Term | Reduction | What the reduction does, read off its code |
|---|---|---|
| Second preimage of the transport id | `R(M, A)` | Takes the challenge key pair as the responder's, makes every other key itself, runs `A` once against `KX` with the initiator's check strengthened to key equality, and returns the key the initiator was sent if it differs from the responder's and has the same id. |
| IND-CCA advantage of the ML-KEM half | `B(M, A)` | Takes the challenge public key as the ML-KEM half of the responder's static key, the challenge ciphertext as the ML-KEM half of the one in act three, and the challenge key as the act three ML-KEM secret. Makes every Diffie-Hellman key pair itself. Runs `A` once. Asks for at most one decapsulation, since there is one responder session. |
| `Dual` advantage | `CA(DP(M, A))` | Asks for the act three key derivation at a salt and a Diffie-Hellman value: at most 5 queries at no more than 2 distinct inputs. Makes the responder's ML-KEM key pair itself. |
| `Mu` advantage, level one | `CB(DP(M, A))` | Asks for HKDF under the chaining keys after act three. At most two keys, one per session. One throwaway query per key, then at most three queries: one for the responder's act four key and two for the initiator's act four key and split. |
| `Mu` advantage, level two | `CC(DP(M, A))` | Asks for the final split. At most two keys, one per session. One throwaway query per key, and one query for the split. |

The query and key counts are read off the code. EasyCrypt checks nothing
about them. `B` decapsulates at most once: the only call to its oracle is
in the responder's act three (`Secrecy.ec` line 345), and the responder
runs that step once. So IND-CCA with a single decapsulation query of the
ML-KEM half would suffice for this game. That is read off the code and not
stated as a lemma.

### How the proof goes

`Schedule.ec` puts the key schedule from act three on behind an interface.
The handshake asks for `temp_k3`, `temp_k4` or the transport keys, and names
the chaining key it means by the salt and the Diffie-Hellman value mixed in
with the act three ML-KEM secret, and by the act four shared secret. It
never holds such a chaining key, nor the ML-KEM secret. Every step about
HKDF is then a lemma about implementations of that interface, for any
program that uses it.

| Lemma | Step | How |
|---|---|---|
| `id_close`, `bad_spr` | `KX(M)` to `KX1(Lazy, M)`: the initiator goes on to act three only if the static key it received is the responder's, not merely one with the same transport id. | An up-to-bad step. The games differ only when the initiator is sent a different key with the same id, and `R` returns that key, so the event's probability is at most `R`'s `SPR` advantage. |
| `lazy_eager` | `KX1(Lazy, M)` equals `KX1(Eager, M)`: the ML-KEM half of the act three encapsulation is drawn at the start of the game. | An eager sampling argument. After the first step act three always encapsulates to the responder's key, so the draw does not depend on the adversary. |
| `kem_upto`, `bad_corr`, `kem_close` | `KX1(Eager, M)` to the ML-KEM IND-CCA game with the real key against `B(M)`. | An up-to-bad step. `B`'s responder uses the key schedule, which holds the challenge key, wherever the game's responder decapsulates the initiator's act three ML-KEM ciphertext. The games agree unless that ciphertext fails to decapsulate to its key, an event fixed before the adversary runs, whose probability is at most the correctness game's. |
| `hop_sched` | The ML-KEM game with a random key against `B(M)` is the handshake over the real schedule from a uniform ML-KEM secret. | Reordering samples. |
| `hopA` | The real schedule is `CA` against the real `Dual` oracle. | The oracle's key is the ML-KEM secret. |
| `hopB` | `CA` against the ideal `Dual` oracle is `CB` against the real multi-key oracle. | What the random function holds at a salt and Diffie-Hellman value is the key the multi-key oracle samples for that chaining key, paired with a stored uniform `temp_k3`. |
| `hopC`, `hopD` | One level at a time, HKDF under a uniform chaining key becomes a random function, and at the split a fresh pair. | A level can be replaced only when its keys are uniform, which the level above provides. The reduction makes the oracle sample a new key at the moment it appears, with one throwaway query at an input the schedule never uses under that key. |
| `hop_final` | In the ideal schedule the two modes are the same game. | The real transport keys are already a fresh uniform pair. |

One detail of the interface is an artifact of the proof. Its `fin`
procedure returns the transport keys on the first call and a fresh uniform
pair on any later call. The handshake calls it at most once.

### Which lemma applies to which suite

The lemmas are about the hybrid as `Handshake.ec` defines it. ML-KEM alone,
or any other KEM with a 32-byte secret, is the instance with a trivial
Diffie-Hellman half: `dh_t` with one value, `dkg` a point mass, and
`dpk_ok` always true. That is argued here and was not checked: no instance
was cloned in EasyCrypt.

`dec_correct` asks for a perfectly correct ML-KEM half. ML-KEM is not
perfectly correct, so `initiator_key_secrecy` does not apply to ML-KEM or
to the draft's hybrids as they are.

`initiator_key_secrecy_delta` drops that hypothesis and pays twice the
ML-KEM half's failure probability. Its hypotheses `enc_ok_ll` and `enc_ll`
ask that ML-KEM encapsulation always returns, to a key that parses and to
an honest key. ML-KEM's encapsulation is of that kind by its
specification; the Go wrapper was not checked for it. Its hypothesis
`dkg_ll` asks that Diffie-Hellman key generation always returns. The Go
P-521 half does not quite meet it: `KeyPair` in `hybrid/p521.go` returns an
error when the seed's low 521 bits are zero or not below the group order,
which its own comment puts below `2^-262` for a uniform seed (stated in
that source, not computed here).

So, strictly:

| Suite | `initiator_key_secrecy` | `initiator_key_secrecy_delta` |
|---|---|---|
| ML-KEM alone | Does not apply: not perfectly correct. | Applies through the trivial Diffie-Hellman instance, with ML-KEM's failure probability, which is an input and not a result here. |
| ML-KEM followed by packed P-521, the draft's hybrid | Does not apply: not perfectly correct. | Does not apply as stated: P-521 key generation can reject a seed. |

The draft's hybrid is the mandatory suite, and the gap is a rejected seed.
Covering it exactly needs either a separate term for the probability that
an encapsulation returns nothing, tracked through both oracles, or a proof
that avoids the termination hypotheses. Neither was done.

For every suite the IND-CCA terms of the bound are the advantage of the
ML-KEM half alone, in the single key pair, single challenge game. For the
draft's hybrid this is ML-KEM's own IND-CCA advantage, which is a property
of ML-KEM and not of the concatenation.

## The negative control

`LeakAttack.ec` defines `KXL`, which is `KX` with one change: the adversary
is also handed the ML-KEM half of the responder's static private key, so it
holds the whole of that key. The oracles are the same code. The adversary
`Att` plays the responder itself: it answers act one with act two, sending
the responder's real static key so that the transport id check passes,
decapsulates act three with the leaked key, writes act four, and compares
the transport keys it computes with what `test` returns.

| Lemma | Statement | Hypotheses |
|---|---|---|
| `leak_real` | With the real keys, `Att` outputs true with probability exactly 1. | The ML-KEM half is perfectly correct; ML-KEM key generation is lossless, and ML-KEM encapsulation to an honest key is; an honest ML-KEM key parses (`mpk_ok_kg`); Diffie-Hellman key generation is lossless (`dkg_ll`), an honest Diffie-Hellman public key parses (`dpk_ok_dkg`), and both parties of an exchange compute the same value (`dh_comm`); the AEAD opens what it sealed (`open0_seal0`, `openpk_sealpk`, `openct_sealct`). |
| `leak_rand` | With a fresh pair, `Att` outputs true with probability at most that of one fixed 256-bit word under the uniform distribution. | None. |
| `dword_w` | That probability is `1 / 2^256`. | None. |

So `Att`'s advantage is at least `1 - 2^-256`. This shows two things. The
hypothesis the target lemmas rest on, that the ML-KEM half of the
responder's static key is not compromised, cannot be dropped. And the game
is not vacuous: its initiator does accept, and what `test` returns does
depend on the mode. `leak_real` gained `mpk_ok_kg` and `openpk_sealpk` in
this port, because the initiator now opens and checks a static key in act
two.

`Accept.ec` shows acceptance for the game's own two sessions:

| Lemma | Statement | Hypotheses |
|---|---|---|
| `fwd_accepts` | With the real keys, against the adversary `Fwd` that only forwards each act to the session it is meant for, the initiator accepts and `test` returns keys, with probability exactly 1. | The same as `leak_real`. |

None of the Diffie-Hellman correctness hypotheses, `mpk_ok_kg` or the AEAD
hypotheses is a hypothesis of the target lemmas. Acceptance is proven under
perfect correctness only; with a KEM that can fail, it holds except with
the failure probability, which is argued and not proven. No instance that
meets the controls' hypotheses was built in EasyCrypt.

The runner and the proofs were mutated by hand, in scratch copies, on
2026-12-21. Each mutation has to make `run.sh` fail, and each did.

| Mutation | Result |
|---|---|
| The proof of `ks_bound` replaced by `admit`. | `FAIL Schedule: contains admit`, exit 1. |
| The premise `is_lossless dkg` deleted from `expected/Secrecy.txt`. | `FAIL Secrecy: printed statements differ from expected/Secrecy.txt`, exit 1. |
| `HS.i2` checks only that the received static key parses, not its transport id. | `FAIL Secrecy: easycrypt exited 1`, at line 846 in `id_upto`. Without the check the property is false, which is argued and not checked: the adversary answers act one with act two under a key of its own, decapsulates act three, and writes act four. |
| In the initiator's static private key that `KX` hands the adversary, the ML-KEM half is replaced by the responder's. | `FAIL Secrecy: easycrypt exited 1`, at line 864 in `id_upto`. |
| The game's responder accepts act one without checking its tag. | `FAIL Secrecy: easycrypt exited 1`, at line 1168 in `kem_upto`. This one is not an attack on the property. It shows only that the proof depends on the game's code matching the reduction's. |

## What is and is not covered

| Property | Covered | Notes |
|---|---|---|
| Secrecy of the initiator's transport keys while the ML-KEM half of the responder's static key is secret | Yes, in the game above, under the assumptions above. | Against an active adversary that holds the initiator's static and ephemeral private keys and the Diffie-Hellman half of the responder's static private key, and knows the transport id. |
| Secrecy if ML-KEM is broken, from the Diffie-Hellman half | No. | The adversary is given the responder's Diffie-Hellman key. |
| Secrecy of the responder's transport keys | No. | The game does not test them. |
| Authentication of either side | No. | Needs the AEAD's integrity and a collision resistant hash. The ProVerif model checks both directions symbolically. |
| Enumeration protection from the pre-shared key | No. | The adversary is given the transport id. The ProVerif model checks it symbolically. |
| More than one session | No. | One initiator session and one responder session. `ks_bound` holds for any program over the schedule; the handshake game and the reductions would have to be rewritten with per-session state. |
| Forward secrecy | No. | The ML-KEM half of the responder's static key is never given out, and the ephemeral private key is given out from the start. |
| Key compromise impersonation | In part. | The adversary holds the initiator's static private key and still cannot tell the initiator's keys from random. No statement says the initiator is talking to the responder. |
| Identity hiding | No. | The AEAD is abstract and nothing is assumed about it. |
| Bad randomness, SEEC | No. | Every random value is fresh and uniform. |
| Transport messages, framing, key rotation | No. | The lemmas stop at the split. |
| Quantum adversaries | No. | See below. |

**Classical adversaries only.** EasyCrypt reasons about classical
probabilistic programs, so every lemma here is about classical adversaries.
The proof uses no random oracle: the HKDF and transport id assumptions are
standard-model assumptions, and the only random functions are the ones the
PRF games introduce, which only reductions query. A version for quantum
adversaries would need each assumption to hold against them; that the
reductions stay valid is plausible, since they run the adversary once
without rewinding, but it is argued and not checked.

## Not done

The table above lists the properties not covered. Beyond those:

- **The hybrid suites exactly.** See [Which lemma applies to which suite](#which-lemma-applies-to-which-suite).
- **The trivial Diffie-Hellman instance in EasyCrypt.** That the lemmas cover ML-KEM alone is argued, not checked.
- **`Dual` from a weaker assumption.** It is stated as an assumption about HMAC-SHA256, not reduced to anything.
- **Multi-key to single-key PRF, and many-query to one-query `Dual`.** The bound is stated in the multi-key and multi-query games.
- **Resource accounting in EasyCrypt.** The query and key counts are read off the code.
- **A comparison with the paper's proof or with Algorithm 17.** Neither was done.
- **Any link to the Go code.** The model is written from the spec and the Go code by reading.
