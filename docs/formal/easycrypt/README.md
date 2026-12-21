# EasyCrypt proof for the X1Kmlkem handshake, first step

This directory holds a computational, game-based proof about the handshake
of [the spec](../../spec/pq-transport.md), checked by EasyCrypt. It proves
one statement and nothing wider:

> In a game with one initiator session and one responder session, against
> an adversary that controls the network and holds every secret key except
> the responder's static private key, the initiator's transport keys cannot
> be told from a fresh uniform pair.

The statement is about the keys at the moment the initiator accepts, in a
run where nothing has been encrypted under them. The spec lets the
responder send transport messages in the same flight as act four, so in a
deployment one of these keys may already have encrypted data by then. The
model leaves the responder's split and its transport messages out, and a
key that has encrypted something the adversary saw is no longer
indistinguishable from random in any model. So this result does not by
itself say that those first messages are protected; that is a statement
about the channel, which is not proven here.

The adversary holds the initiator's static and ephemeral private keys from
the start. The secrecy proven therefore rests on one thing only: the secret
encapsulated to the responder's static key in act one.

The bound is the KEM's IND-CCA advantage plus two assumptions on HKDF, each
against an explicit reduction. The statement is about classical
adversaries. It says nothing about authentication, forward secrecy, the
responder's keys, more than one session, or the transport layer. The
section [What is and is not covered](#what-is-and-is-not-covered) lists
each.

This is not a proof that the protocol is secure. It is a proof of one
secrecy property of an abstract model of the four acts, under assumptions
about the KEM and HKDF that are themselves not proven here.

The page has two parts. The first lists where the spec departs from the
Post Quantum Noise paper, and for each departure whether it could matter to
a proof. The second describes what was proven.

## Departures of the spec from the paper

The spec's security section says that the paper proves its patterns secure
and that nobody has checked that the proof survives the spec's choices.
That is still true after this work. The paper's proofs (its Appendix A
onward) were not read for this page either: the repository's
[notes on the paper](../../raw/2026-12-07-pq-noise-paper.md) record which
parts were read, and the proofs are not among them. So the last column
below is a judgment about what a proof of that kind has to handle, not a
comparison with the paper's proof line by line. The fourth column says
what the lemmas in this directory do about the point.

The first seven rows are the spec's own table, "Choices the source does not
settle". The rest were found while writing the model: they are places where
the spec follows BOLT 8 and the paper's pattern has nothing of the kind.

| # | Point | Spec | Paper | In the lemmas here | Could it matter to a proof |
|---|---|---|---|---|---|
| 1 | `e` in act one | Sent in the clear and hashed into `h`. | The prose agrees. Algorithm 16 encrypts it under `temp_k1`. | As the spec. The adversary is also given the ephemeral private key. | Not for key secrecy or authentication. `e` is authenticated by the act one tag through `h` either way, and it identifies nobody. |
| 2 | Act three | Two AEAD calls under `temp_k2`: the static key at nonce 1, an empty payload at nonce 2. | One AEAD call over both. | As the spec, with the AEAD abstract. | Little. A proof needs the AEAD to stay secure for four uses of `temp_k2` at distinct nonces instead of three. The extra tag adds one more forgery case to an authentication argument. |
| 3 | End of act four | A tag under `temp_k3`, then `Split`: the transport keys are `HKDF(ck, zero)`. The responder may send transport messages in the same flight as act four. | The transport keys come straight from the last `MixKey`, and the fourth message's payload is under one of them. | The tag and the split are as the spec, and are the third level of the key schedule in `Schedule.ec`. The responder's split and anything it sends afterwards are left out. | Yes, to the shape of a proof. The transport keys are one more PRF step away, and the confirmation tag is under a key that is independent of them once HKDF is replaced by a random function. The contrast with the paper is smaller than it looks: in both layouts the responder may encrypt under a transport key before the initiator has accepted, in Algorithm 16 inside the fourth message and in the spec right after it. A key indistinguishability statement holds only for a run in which that has not happened, which is the run modelled here. |
| 4 | Prologue and the responder's static key | Both hashed into `h` before act one. | The prose says both are hashed. Algorithm 16 hashes neither. | Abstract: `h0` is any function of the responder's key. Nothing is assumed about it. | Not for key secrecy. Yes for authentication: the tags bind the responder's key only through `h`, so a proof that the initiator and responder agree on who the responder is needs this hash, and needs the hash to be collision resistant. |
| 5 | KEMs per role | One KEM for static and ephemeral keys. | Up to three, with IND-CCA for the static ones and IND-1CCA for the ephemeral one. | One KEM. Only the responder's static key pair is used as a secret. | Not by itself. The key pairs are still independent, and IND-CCA implies IND-1CCA. It would matter if one key pair served two roles or two protocols. Whether the transport static key is also the pq-sphinx onion key is open in `docs/next.md`; a shared key gives the adversary a second decapsulation service that this proof does not include. A symbolic joint model is in [../proverif/shared-key](../proverif/shared-key/README.md); the computational question is open. |
| 6 | SEEC | Recommended, not required, and local. | Every algorithm uses SEEC, and the theorems are stated with it. Table 2 gives different stages without it. | Not modelled. Every random value is fresh and uniform. | Yes. The paper's results with SEEC do not apply to an implementation that does not use it, and its bad-randomness guarantees are lost. The lemmas here assume good randomness throughout. |
| 7 | Algorithm 16's receive function for message two | Not followed. | Decrypts the `ekem` ciphertext under `temp_k1`, which its own send function does not encrypt. | As the spec. | No. It is taken to be an error in the generated pseudocode. |
| 8 | Version byte | The first byte of every act. Compared with the suite's version and never hashed. | No such byte. | Left out of the model. | Not for one suite: a changed byte only aborts. It could matter once a node speaks more than one version. The KEM name is in the protocol name and so in `h`, but the version byte is in neither, so two versions that shared a protocol name could not be told apart by the transcript hash. |
| 9 | First key derivation | `HKDF(ck0, ss)` with `ck0 = SHA256(protocolName)`, a public constant, as the salt. | The key chain is abstracted as a "hash object". | Stated as its own assumption, `ExtReal` against `ExtIdeal`. | Yes. With a public salt, HKDF is keyed by its input keying material in the first step and by its salt in every later one. A proof needs HKDF to behave as a PRF both ways. The spec's KEM requirements do not say so. BOLT 8 has the same structure. |
| 10 | Transport framing and rotation | BOLT 8's: each message is two AEAD calls, a length and a body, and each key is replaced by `HKDF(ck, k)` every 1000 nonces. | Messages are AEAD ciphertexts under the split keys. | Not modelled. The lemmas stop at the split. | Yes, to a proof of channel security in the paper's model. Rotation is a further PRF chain that the paper's stages do not have, and the separately encrypted length is a second ciphertext per message. Neither changes the handshake. |
| 11 | Explicit decapsulation failure | The reader aborts as on a tag failure, and must not continue with a default secret. | Not found in the parts of the paper that were read. | Covered. `dec` may return nothing, and both sessions then abort. | Only if ignored. A reader that continued past a failed act one decapsulation with a fixed secret would accept a tag anyone can compute; the spec says so. |
| 12 | Who is authenticated when | The responder may send data with act four. It treats the initiator as authenticated only after the initiator's first transport message. | Table 2 puts initiator authenticity at stage 5, which is the same point. | Not modelled. No lemma here is about authentication. | No departure. It is listed because the lemmas here stop before that point. |
| 13 | Order of act one | `e`, then `skem`, as in the Noise ML-KEM draft. | `skem`, then `e`. | As the spec. The lemmas were first checked with the paper's order, and hold with the same bounds. | Not for key secrecy: both fields are in `h` before the tag in either order. |

Rows 3, 6, 9 and 10 are the ones a full proof would have to treat
differently from the paper. Row 3 and row 9 are handled in this
directory, for the one property proven. Rows 6 and 10 are not touched.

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
`Schedule.ec`. A run took 12.4 seconds of wall time on the development
machine on 2026-12-08. `make check` does not run it.

## Files

| File | Lines | Contents |
|---|---:|---|
| `Handshake.ec` | 460 | The primitives, the assumption games, and the handshake game `KX`. Definitions only. |
| `Schedule.ec` | 618 | The key schedule behind an interface, and the steps that replace it by independent uniform values: `ks_bound`. |
| `Secrecy.ec` | 854 | The reduction to the KEM, and the two target lemmas `initiator_key_secrecy` and `initiator_key_secrecy_delta`. |
| `LeakAttack.ec` | 218 | The negative control: `leak_real` and `leak_rand`. |
| `Accept.ec` | 130 | The honest run reaches acceptance: `fwd_accepts`. |
| `run.sh`, `expected/` | | The runner and the statements it checks against. |

## Tool versions

Recorded on 2026-12-08 from `easycrypt config`, `opam list` and
`z3 --version`.

| Component | Version |
|---|---|
| EasyCrypt | git hash `r2026.10-27-g95e489c`, opam switch `pq-formal` |
| OCaml | 5.2.1 |
| Why3 | 1.9.0 |
| Alt-Ergo | 2.4.3 |
| Z3 | 5.4.2 |

Each file was also checked with one prover at a time
(`easycrypt compile -no-eco -p Alt-Ergo` and `-p Z3`). With Alt-Ergo alone
all five files pass. With Z3 alone `Schedule.ec` fails at one `smt` call,
line 452, in the lemma `get2_C`, and `Accept.ec` fails too; the other three
files pass. So the development needs Alt-Ergo.

The proofs call an SMT solver on 108 lines by a text count (`smt` or
`/#`): 30 in `Schedule.ec`, 67 in `Secrecy.ec`, 3 in `LeakAttack.ec` and 8
in `Accept.ec`.
Those calls close case splits over the oracles' branches and facts about
finite maps. None of them is a probabilistic step: every sampling is
coupled by an explicit `rnd`, and every assumption is applied by rewriting
with a game equality.

## The model

`Handshake.ec` is written from the spec, act by act. It was compared with
the spec's steps by reading. It is not generated from the Go code, and
nothing links it to the Go code mechanically.

**Sizes and types.** Chaining keys, handshake keys, transport keys and KEM
shared secrets are one type, 256-bit words, and every random value in every
game is uniform on it.

**The KEM** is three operators: a key generation distribution, an
encapsulation distribution for each public key, and a deterministic
decapsulation that may fail. The distributions may be sub-distributions.
Nothing is assumed about what decapsulation returns for a ciphertext nobody
encapsulated, so explicit rejection and ML-KEM's implicit rejection are
both covered. `pk_ok` is whether received bytes parse as a public key.

**HKDF** is one operator, `hkdf salt ikm`, returning two words. The second
argument is `None` for the zero-length input of the final split and `Some`
of a shared secret otherwise. `ck0` is the chaining key after
initialization, a constant.

**The hash and the AEAD are abstract, and the target lemmas assume nothing
about them.** `h0` is the handshake hash after initialization as a function
of the responder's key, and there is one mixing function per kind of data.
`seal0` and `open0` are the AEAD on an empty plaintext, and there is a
seal and open pair for a public key and for a KEM ciphertext. The lemmas
hold for any choice of these functions, including a hash that is constant
and an AEAD that hides and authenticates nothing. That is a fact about the
property, not a weakness of the proof: the transport keys depend on the
three shared secrets only, and the first of them is enough to hide the
keys. It also shows how little this property says. Authentication is where
the hash and the AEAD do their work, and it is not proven here.

**Modelling assumptions that are not hypotheses of any lemma.** These are
built into the types and the games, so EasyCrypt does not list them:

- The KEM's shared secret is a 32-byte word, and the random key of the IND-CCA game is uniform on such words.
- Decapsulation is a deterministic function of the private key and the ciphertext.
- Key generation, encapsulation and every other sampling use fresh, independent randomness.
- A public key received from the network either parses (`pk_ok`) or does not, and encapsulation to any key of the type is a distribution, possibly one that returns nothing.

**Left out of the model.**

- The version byte (row 8 above).
- The last hash update of each side, `h = SHA256(h || t)` after the act four tag. Nothing reads `h` afterwards.
- The responder's split into transport keys, and every transport message, the responder's first flight included.
- Byte encodings and lengths: acts are tuples of typed values.
- Erasure of the ephemeral private key and of handshake state.
- Decapsulation errors other than rejection of a ciphertext. The Go code can return an error for a key of the wrong type; the model has one key type.

### The game

`KX(M, A)` in `Handshake.ec`:

1. Samples the responder's static key pair, the initiator's static key pair and the initiator's ephemeral key pair.
2. Runs the initiator's act one.
3. Runs the adversary `A` on the two static public keys, act one, the initiator's static private key and the initiator's ephemeral private key.

The adversary drives both sessions through five oracles, in any order and
with any messages:

| Oracle | What it does |
|---|---|
| `r1` | The responder reads act one and returns act two. |
| `r3` | The responder reads act three and returns act four. |
| `i2` | The initiator reads act two and returns act three. |
| `i4` | The initiator reads act four and says whether it accepted. |
| `test` | Returns the initiator's transport keys if it has accepted. |

Each session is a state machine that runs each step once and stops for good
when a check fails, as the spec's abort does. `M` is the mode: with
`RealKey` the initiator stores the keys it derived, and with `RandKey` it
stores a fresh uniform pair. The adversary's advantage is the difference
between the probabilities that it outputs true in the two modes.

Four things about this game limit what the lemmas say.

- **The responder's transport keys are never given out and never used.** A
  standard key exchange model lets the adversary see the key of any session
  that is not the tested session's partner. This game has no such query.
  So the lemmas do not say that a responder session with a different
  transcript holds an independent key. Proving that needs the AEAD and the
  hash, which this proof does not touch.
- **The adversary never gets the responder's static private key**, not
  even after the handshake. So there is no forward secrecy statement.
- **The mode is applied when the initiator accepts**, and `test` returns
  the stored pair. This is the usual test query with the sampling moved
  earlier.
- **The initiator's act one is made before the adversary runs.** The
  initiator opens the connection, so act one takes no input from the
  network. A game in which the adversary may talk to the responder before
  asking for act one is not the one proven; that the two are equivalent is
  argued here and not checked.

### The assumptions

| Assumption | Game | What it says |
|---|---|---|
| The KEM is IND-CCA | The standard library's `IND_CCA_P` from `KeyEncapsulationMechanisms`: one key pair, one challenge ciphertext, a decapsulation oracle that refuses the challenge, and a random key uniform on 256-bit words. | Applied to the responder's static key. |
| `Ext`: HKDF keyed through its input keying material, at a public salt | `ExtReal` against `ExtIdeal` in `Handshake.ec`. The adversary gets either `hkdf ck0 (Some k)` for a uniform `k` or two uniform words. | This is not the plain PRF assumption on HKDF. The salt `ck0` is public and the secret enters as the message of the first HMAC call, so it is a dual-PRF style assumption on HMAC-SHA256: HMAC keyed through its message, for one query at one fixed public key. |
| HKDF keyed by its salt is a PRF, with several keys | `MuGame(MuReal)` against `MuGame(MuIdeal)` in `Handshake.ec`. Keys are named by an index and sampled on first use. The real oracle answers with HKDF under the named key, the ideal one with a random function of the index and the input. | The multi-user form of PRF security. |

The multi-key PRF game is this development's own definition; the standard
library has none. It is used because the adversary decides during the game
whether the two sessions share a chaining key, which a single-key game
cannot follow without guessing. A standard hybrid argument bounds an
advantage in the multi-key game by the number of keys times a single-key
advantage, so it loses a factor of the number of keys: 1 for `CB` and at
most 2 for each of `CC` and `CD`, by the counts below. That step is not
mechanized here.

## What is proven

| Lemma | File | Hypotheses | Bound on the advantage |
|---|---|---|---|
| `initiator_key_secrecy` | `Secrecy.ec` | `dec_correct`: the KEM is perfectly correct. | The ten terms below. |
| `initiator_key_secrecy_delta` | `Secrecy.ec` | `A_ll`: the adversary terminates when its oracles do. `enc_ok_ll`: encapsulation to a key that parses always returns. | The same ten terms plus `2 * Pr[KEM.Correctness(K) fails]`. |
| `ks_bound` | `Schedule.ec` | None. | For any program over the key schedule, the gap between the real schedule and the ideal one is at most one `Ext` term and three `Mu` terms. |
| `leak_real`, `leak_rand` | `LeakAttack.ec` | See [the negative control](#the-negative-control). | An adversary holding the responder's static key has advantage at least `1 - 2^-256`. |

Every hypothesis is a premise of the lemma that uses it. There is no global
axiom and no `admit`, and the runner fails if either appears. The lemmas
also carry the usual memory restriction: the adversary `A` cannot read or
write the state of the games or the reductions.

That restriction is on `A` only. The lemma statements do not themselves
stop a reduction from reading its challenger's state, for example the
decapsulation oracle's private key or the multi-key oracle's key table. A
bound against such a reduction would be worthless, so the reductions were
inspected, and none does:

| Reduction | Where | What it touches |
|---|---|---|
| `B` | `Secrecy.ec` lines 262 to 273, with `Body` at 215 and `SO` at 33 | Its three arguments, its own state (`BV`, `KV`, `SO`), and the oracle through `decaps` alone. It never names `KEM.O_CCA2_Default`. |
| `CA` | `Schedule.ec` line 127 | Its argument and `KV`. |
| `CB`, `CC`, `CD` | `Schedule.ec` lines 179, 240 and 308, with `KSb`, `KSc`, `KSd` at 141, 195 and 256 | `KV` and the oracle through `f` alone. They never name `MuReal` or `MuIdeal`. |

For the handshake program `DP(M, A)` that `CA` to `CD` wrap, EasyCrypt did
check this: `ks_bound` is stated for programs that do not touch `KV`,
`MuReal` or `MuIdeal`, and applying it to `DP(M, A)` passes that check.
`DP` makes the responder's key pair itself, which is legitimate there: the
KEM game is over by that point.

`B` also never asks its oracle about the challenge ciphertext. In `SO.r1`
the test `m.`2 = ct1` at `Secrecy.ec` line 64 sends the initiator's own
ciphertext down the branch that uses the key schedule, and the one `decaps`
call, at line 84, is in the other branch.

The ten terms, each for `M` in `RealKey` and `RandKey`:

| Term | Reduction | What the reduction does, read off its code |
|---|---|---|
| IND-CCA advantage of the KEM | `B(M, A)` | Takes the challenge public key as the responder's static key, the challenge ciphertext as the one in act one, and the challenge key as the act one secret. Runs `A` once. Asks for at most one decapsulation, since there is one responder session. |
| `Ext` advantage | `CA(DP(M, A))` | Takes the two words as the chaining key and `temp_k1` after act one. Makes the responder's key pair itself. |
| `Mu` advantage, level one | `CB(DP(M, A))` | Asks for HKDF under the chaining key after act one. One key, the index `[]`. One throwaway query, then at most five queries at no more than two distinct inputs: one for each of the responder's two steps when it is on the honest chain, and three for the initiator's. |
| `Mu` advantage, level two | `CC(DP(M, A))` | Asks for HKDF under the chaining keys after act two. At most two keys, one per session, and one if both sessions mixed in the same secret. One throwaway query per key, then at most three queries: one for the responder's act four and two for the initiator's. |
| `Mu` advantage, level three | `CD(DP(M, A))` | Asks for the final split. At most two keys. One throwaway query per key, and one query for the split. |

The query and key counts are read off the code. EasyCrypt checks nothing
about them.

`B` decapsulates at most once: the only call to its oracle is in the
responder's act one (`Secrecy.ec` line 84), and the responder runs that
step once. So IND-CCA with a single decapsulation query (IND-1CCA) of the
responder's static key would suffice for this game. That is read off the
code and not stated as a lemma.

The lemmas as EasyCrypt prints them are in `expected/Secrecy.txt`.

### How the proof goes

`Schedule.ec` puts the key schedule behind an interface. The handshake asks
for `temp_k1`, `temp_k2`, `temp_k3` or the transport keys, and names the
chaining key it means by the shared secrets mixed in after act one. It
never holds such a chaining key. Every step about HKDF is then a lemma about
implementations of that interface, for any program that uses it, and the
handshake is one such program.

| Lemma | Step | How |
|---|---|---|
| `hop_kem` | `KX(M)` is the KEM's game with the real key against `B(M)`. | `B`'s responder uses the challenge key where the game's responder decapsulates the initiator's own ciphertext, which the decapsulation oracle refuses. That is exact only if the ciphertext decapsulates to its key: `dec_correct`. |
| `hop_sched` | The KEM's game with a random key against `B(M)` is the handshake over the real schedule from a uniform act one secret. | Reordering samples. |
| `hopA_real`, `hopA_ideal` | The first HKDF call becomes two uniform words. | The reduction `CA` is handed the words. |
| `hopB`, `hopC`, `hopD` | One level of the chain at a time, HKDF under a uniform chaining key becomes a random function. | A level can be replaced only when its keys are uniform, which the level above provides. In the game above, a new key appears when a new shared secret is first mixed in. The reduction makes the oracle sample its key at that moment with one throwaway query at an input the schedule never uses under that key. |
| `hopE` | The random function at the final split is a fresh pair. | The split is asked for once. |
| `hop_final` | In the ideal schedule the two modes are the same game. | The real transport keys are already a fresh uniform pair, so replacing them by another changes nothing. |
| `kem_upto`, `bad_corr`, `kem_close` | `hop_kem` with a failure rate. | An up-to-bad step. The games agree unless the act one ciphertext fails to decapsulate to its key. That event is fixed before the adversary runs. Its probability is at most the correctness game's. |

One detail of the interface is an artifact of the proof. Its `fin`
procedure returns the transport keys on the first call and a fresh uniform
pair on any later call. The handshake calls it at most once, and `hop_kem`
proves that under the invariant it carries.

### Which lemma applies to which suite

`dec_correct` asks for a perfectly correct KEM. ML-KEM is not perfectly
correct, so `initiator_key_secrecy` does not apply to ML-KEM or to any
hybrid that contains it, as they are.

`initiator_key_secrecy_delta` drops that hypothesis and pays twice the
KEM's failure probability. Its hypothesis `enc_ok_ll` asks that
encapsulation to a key that parses never fails to return. ML-KEM's
encapsulation is of that kind by its specification; the Go wrapper was not
checked for it. The Go DHKEM's is not: `Encapsulate` in pq-sphinx's
`kem/dhkem.go` returns an error when its seed is not a valid scalar, as
`DeriveKeyPair` does on a seed that is zero or not below the group order.
So a hybrid that contains it has an encapsulation that can fail, with a
probability that was not computed here.

So, strictly:

| Suite | `initiator_key_secrecy` | `initiator_key_secrecy_delta` |
|---|---|---|
| ML-KEM alone | Does not apply: not perfectly correct. | Applies, with ML-KEM's failure probability, which is an input and not a result here. |
| A DHKEM alone | Applies if encapsulation is treated as a sub-distribution; perfect correctness holds given the group laws. | Does not apply as stated: encapsulation can reject a seed. |
| DHKEM with ML-KEM | Does not apply. | Does not apply as stated, for the same reason. |

The hybrid row is the one that matters most, and neither lemma covers it
exactly. The gap is the rejected seed. Removing `enc_ok_ll` was looked
at and left, because it is not the small step it is in pq-sphinx's
combiner proof. There, the oracles sample nothing, so no encapsulation
needs to be lossless. Here the responder encapsulates inside two oracles,
to keys the adversary chooses, and the up-to-bad rule needs those oracles
to terminate once the failure event has happened. The correctness game
says nothing about encapsulation to a key that was not honestly generated,
so that probability cannot be charged to it. Covering the hybrids needs
either a separate term for the probability that an encapsulation returns
nothing, with its own failure event tracked through both oracles, or a
proof that avoids the termination hypothesis. Neither was done.

For a hybrid suite the first two terms of the bound are the hybrid KEM's
IND-CCA advantage, in the single key pair, single challenge game. That is
the game in which pq-sphinx's EasyCrypt development proves the hybrid
combiner IND-CCA if either half is. The two results fit together on paper.
They were not composed in EasyCrypt: they live in two repositories and
clone the library's KEM theory separately.

## The negative control

`LeakAttack.ec` defines `KXL`, which is `KX` with one change: the adversary
is also handed the responder's static private key. The oracles are the same
code. The adversary `Att` decapsulates act one, writes acts two and four
itself, and compares the transport keys it computes with what `test`
returns.

| Lemma | Statement | Hypotheses |
|---|---|---|
| `leak_real` | With the real keys, `Att` outputs true with probability exactly 1. | The KEM is perfectly correct; key generation is lossless, and encapsulation to an honest key is; the AEAD opens what it sealed (`open0_seal0`, `openct_sealct`). |
| `leak_rand` | With a fresh pair, `Att` outputs true with probability at most that of one fixed 256-bit word under the uniform distribution. | None. |
| `dword_w` | That probability is `1 / 2^256`. | None. |

So `Att`'s advantage is at least `1 - 2^-256`. This shows two things. The
hypothesis the target lemmas rest on, that the responder's static key is
not compromised, cannot be dropped. And the game is not vacuous: its
initiator does accept, and what `test` returns does depend on the mode.

`LeakAttack.ec` shows the initiator accepting when the adversary plays the
responder. `Accept.ec` shows it for the game's own two sessions:

| Lemma | Statement | Hypotheses |
|---|---|---|
| `fwd_accepts` | With the real keys, against the adversary `Fwd` that only forwards each act to the session it is meant for, the initiator accepts and `test` returns keys, with probability exactly 1. | The KEM is perfectly correct; key generation is lossless, and encapsulation to an honest key is; an honest key parses (`pk_ok_kg`); the AEAD opens what it sealed (`open0_seal0`, `openpk_sealpk`, `openct_sealct`). |

So the honest run of `KX` reaches acceptance. That is proven under perfect
correctness only; with a KEM that can fail, it holds except with the
failure probability, which is argued and not proven.

The control's hypotheses can hold together with the target lemma's. Any
perfectly correct KEM with total algorithms and any correct AEAD meet
them. No such instance was built in EasyCrypt.

The runner and the proofs were also mutated by hand, in a scratch copy, on
2026-12-08. Each mutation has to make `run.sh` fail, and each did.

| Mutation | Result |
|---|---|
| The proof of `ks_bound` replaced by `admit`. | `FAIL Schedule: contains admit`, exit 1. |
| A line `axiom foo : true.` added to `Handshake.ec`. | `FAIL Handshake: declares a global axiom`, exit 1. |
| The `dec_correct` premise deleted from `expected/Secrecy.txt`. | `FAIL Secrecy: printed statements differ`, exit 1. |
| `KX` hands the adversary the responder's static private key in place of the initiator's. | `FAIL Secrecy: easycrypt exited 1`, at the end of `hop_kem`. |
| The game's responder accepts act one without checking its tag. | `FAIL Secrecy: easycrypt exited 1`, in `hop_kem`. This one is not an attack on the property. It shows only that `hop_kem` depends on the game's code matching the reduction's. |

## What is and is not covered

| Property | Covered | Notes |
|---|---|---|
| Secrecy of the initiator's transport keys while the responder's static key is secret | Yes, in the game above. | Against an active adversary that holds the initiator's static and ephemeral private keys. |
| Secrecy of the responder's transport keys | No. | The game does not test them. They rest on the initiator's static key through act four, and on the ephemeral key through act two. |
| Authentication of either side | No. | Needs the AEAD's integrity and a collision resistant hash. Neither assumption appears here. The ProVerif model checks both directions symbolically. |
| More than one session | No. | One initiator session and one responder session. The key schedule lemma `ks_bound` holds for any program over the schedule, so it would serve several responder sessions that receive the same act one. The handshake game and `hop_kem` would have to be rewritten with per-session state. More initiator sessions need a multi-challenge IND-CCA notion or a hybrid argument that loses a factor of the number of sessions. |
| Forward secrecy | No. | The responder's static key is never given out. Forward secrecy rests on the ephemeral KEM, and these lemmas hand the ephemeral private key to the adversary, so they say nothing about it. The ephemeral KEM's IND-CCA security is not used anywhere in this proof. |
| Key compromise impersonation | In part. | The adversary holds the initiator's static private key and still cannot tell the initiator's keys from random. That is the secrecy half of resistance to key compromise impersonation, for the initiator. No statement says the initiator is talking to the responder. |
| Identity hiding | No. | The AEAD is abstract and nothing is assumed about it. The ProVerif model checks it symbolically. |
| Bad randomness, SEEC | No. | Every random value is fresh and uniform. |
| Transport messages, framing, key rotation | No. | The lemmas stop at the split. |
| A static key shared with pq-sphinx | No. | See row 5 of the departures. |
| Quantum adversaries | No. | See below. |

**Classical adversaries only.** EasyCrypt reasons about classical
probabilistic programs, so every lemma here is about classical adversaries.
The proof uses no random oracle: both HKDF assumptions are standard-model
assumptions, and the only random functions are the ones the PRF games
introduce, which only reductions query.

What follows is argued, not checked. A version for quantum adversaries
would need the KEM to be IND-CCA against quantum adversaries, which for
ML-KEM is a quantum random oracle model result about its hashes, and HKDF
to satisfy both assumptions against quantum adversaries that make classical
queries. The reductions run the adversary once, straight through, without
rewinding, and answer classical queries, so it is plausible that they stay
valid. Checking that needs a tool with a quantum program logic.

## Not done

- **Authentication, and with it the secrecy of keys across sessions with different transcripts.** This is the larger half of a proof of the handshake, and the part the paper's theorems are mostly about.
- **Forward secrecy and the ephemeral KEM.**
- **The hybrid suites exactly.** See [Which lemma applies to which suite](#which-lemma-applies-to-which-suite).
- **Multi-key to single-key PRF.** The bound is stated in the multi-key game.
- **Resource accounting in EasyCrypt.** The query and key counts are read off the code.
- **A comparison with the paper's proof.** The proofs in the paper were not read.
- **Any link to the Go code.** The model is written from the spec.
