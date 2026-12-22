# The EasyCrypt games in VCVio

This workspace restates the games of the [EasyCrypt
proof](../easycrypt/README.md) of the `X1X1psk0+mlkem` handshake in Lean 4
with
[VCVio](https://github.com/Verified-zkEVM/VCVio/tree/a67dc14a18c8fb0327b8d23d7207652d5f318c29),
and proves three of that proof's game steps again: `hop_sched`, `hopA` and
`hop_final`. Five more steps are stated as propositions and not proved
here. The target statement, initiator key secrecy under perfect
correctness, is proved here only from those five as hypotheses.

Nothing here is a proof that the protocol is secure. The EasyCrypt proof is
the checked proof of the statement; this workspace checks parts of it a
second time, in a different tool, on games written a second time. Like the
EasyCrypt proof, every result here is a reduction: it bounds one game by
others and says nothing about whether ML-KEM, HKDF or the transport id hash
meet the assumptions.

The workspace was first written for draft 0's `X1Kmlkem`, and was ported to
`X1X1psk0+mlkem` on 2026-12-21, after the EasyCrypt proof
([ADR-005](../../adr/005-connect-by-node-id.md)).
[Changes from draft 0](#changes-from-draft-0) lists what moved.

## Building

`make vcvio` from the repository root runs `lake build` here. It is not
part of `make check`. The workspace pins Lean 4.36.0 and the same VCVio
commit as libp521's `lean-vcv` workspace, and `lake-manifest.json` is that
workspace's manifest with the package renamed, so the two resolve to the
same Mathlib and VCVio revisions. `lake exe cache get` fetches the Mathlib
cache and `lake build` builds the rest.

With the dependencies built, building this workspace's own modules (the
eleven files under `PqNoiseVCV/` and the root) from an empty `.lake/build`
took 31.37 seconds of wall time and 21.08 seconds of user time on
2026-12-22, measured with `/usr/bin/time -p make vcvio` on a machine whose
one-minute load average was 13.64 at the end of the run. The dependencies
were a copy of the built `.lake/packages` of libp521's `lean-vcv`
workspace, which has the same manifest.

`PqNoiseVCV/Axioms.lean` fails the build if any listed theorem depends on
an axiom other than `propext`, `Classical.choice` and `Quot.sound`. A
`sorry` would appear there as `sorryAx`. The build prints the axioms of
each listed theorem; on 2026-12-22 all thirteen showed exactly those three.
No file in the workspace contains `sorry` or declares an `axiom`, before
the port or after it.

## What is modelled

The model follows `Handshake.ec`, `Schedule.ec` and `Secrecy.ec`, and the
names say which EasyCrypt module each definition restates.

| File | What it holds | EasyCrypt |
|---|---|---|
| `Suite.lean` | `Suite`: the abstract ML-KEM half, Diffie-Hellman half, transport id, HKDF, hash and AEAD; the hybrid KEM; `preAct1`, the pre-shared key and nonce steps before act one's tag; `Mode`. | `Handshake.ec` types and ops, `HK`, `RealKey`, `RandKey` |
| `Handshake.lean` | `hsSpec`, `Adversary`, the five oracles, `kx`. | `HS`, `KX` |
| `Assumptions.lean` | `indCCA`, `dualReal` and `dualIdeal`, `muReal` and `muIdeal`, `spr`. | `IND_CCA_P`, `DualGame`, `MuGame`, `SPR` |
| `Schedule.lean` | `ksSpec`, `KV`, the schedules `ksa`, `ks3`, `ksx`, `ksb`, `ksc`, and `withPick`. | `KS`, `KV`, `KSa`, `KS3`, `KSx`, `KSb`, `KSc` |
| `Reduction.lean` | `SO`, `body`, `dp`, `ksg`, and the reductions `redB`, `redA`, `redB1`, `redC`. | `SO`, `Body`, `DP`, `KSG`, `B`, `CA`, `CB`, `CC` |
| `KX1.lean` | `HS1.i2`, `kx1`, and the reduction `redR`. | `HS1`, `KX1(Lazy, M, A)`, `R` |
| `Final.lean` | `hop_final`. | `hop_final` |
| `HopA.lean` | `hopA`. | `hopA` |
| `HopSched.lean` | `hop_sched`. | `hop_sched` |
| `Statement.lean` | `InitiatorKeySecrecy`, the five unproved steps as propositions, and the theorem that derives the first from the others. | `initiator_key_secrecy` |
| `Axioms.lean` | The axiom check. | |

The KX game has one initiator session and one responder session. It
samples the three hybrid key pairs and the act one nonce, and runs the
initiator's act one: the pre-shared key, which is the responder's transport
id, then the nonce, the ephemeral public key and a tag. The adversary is
handed both static public keys, act one, the initiator's static and
ephemeral secret keys, and the Diffie-Hellman half of the responder's
static secret key, and then calls `r1`, `r3`, `i2`, `i4` and `test` in any
order with any messages, as in EasyCrypt. The initiator's `i2` goes on to
act three only if the static key it received has the responder's transport
id and parses. The adversary may also sample uniformly: its type is
`OracleComp (unifSpec + hsSpec S) Bool`, and the oracles are a stateful
handler. All 32-byte values are one type `W` and the nonce is a type `N`,
each with a uniform distribution; nothing depends on their sizes. The
transport id, the HKDF calls on the pre-shared key and on the nonce, the
hash and the AEAD are functions with no assumption on them.

Where this model departs from the EasyCrypt one, it says so in the code.
The departures are these.

* The mode is applied in the key schedule's answer to `fin`, by
  `withPick`, rather than in the initiator's `i4` after it calls `fin`. In
  EasyCrypt nothing happens between the two calls, so the adversary sees
  the same program; the gain is that `dp` and `body` do not depend on the
  mode, and `hop_final` becomes a statement about two schedule handlers.
* The IND-CCA game is the one-stage, fixed-bit game of EasyCrypt's
  `IND_CCA_P`, not VCVio's two-phase `KEMScheme.IND_CCA_Game`. pq-sphinx's
  VCVio workspace uses VCVio's game and relates its advantage to the two
  fixed-bit experiments; that relation is not restated here.
* `DualGame` is VCVio's `PRFScheme` experiment with a uniform key, whose
  input is the pair of a salt and a Diffie-Hellman value, and its ideal
  side, like `MuGame`'s, is VCVio's lazy random oracle. A 64-byte answer is
  VCVio's uniform pair, which samples the two halves independently as
  EasyCrypt does.
* The real schedule takes the ML-KEM secret as a parameter, so `KSG` draws
  it with an `init` computation instead of storing it in `KV`.
* `KX1` keeps the second preimage `bw` as a second component of the oracle
  state rather than in a module of its own. Its `i2` draws the act three
  encapsulation as `hencaps` to the responder's key, which is what
  EasyCrypt's `Lazy.get` and the Diffie-Hellman draw after it do on the
  path where act three is built, since there the responder's key parses.
  `Ev.used` is not kept, since nothing in `KX1(Lazy, M, A)` reads it.
* Session values that EasyCrypt leaves at `witness` start at `default`.
* The KEM decapsulation `dec` is deterministic and the encapsulation and key
  generations are `ProbComp`, which never fail. EasyCrypt allows
  sub-distributions; VCVio's `ProbComp` is lossless. So the termination
  hypotheses of the EasyCrypt lemmas (`A_ll`, `enc_ok_ll`, `enc_ll` and
  `dkg_ll`) have no counterpart here, and this model cannot express the gap
  the EasyCrypt README records for packed P-521, whose key generation can
  reject a seed.

## What is proved here

Each of these is checked by `lake build` and listed in `Axioms.lean`. All but
`initiator_key_secrecy_of_hops` have no hypotheses beyond the suite; that one
takes the five unproved steps as hypotheses, as its row says.

| Theorem | Statement |
|---|---|
| `hop_final` | For every program `D` over the key schedule, `ksgIdeal S .real D =ᵈ ksgIdeal S .rand D`: under the ideal schedule, the real transport keys and a fresh uniform pair give the same output distribution. |
| `hopA` | For every mode and every `D`, `ksgReal S M D = dualReal S (redA S M D)`, an equality of computations: the real schedule from a uniform ML-KEM secret is the reduction `redA` against the real `DualGame` oracle. |
| `hop_sched` | For every mode and adversary, `indCCA S true (redB S M A) =ᵈ ksgReal S M (dp S A)`: with a uniform key in place of the act three ML-KEM secret, the IND-CCA reduction is the handshake over the real schedule. |
| `initiator_key_secrecy_of_hops` | `HopId S → HopKem S → HopB S → HopC S → HopD S → InitiatorKeySecrecy S`. |

`InitiatorKeySecrecy S` says: if the ML-KEM half is perfectly correct, then
for every adversary `A`, the gap between `kx S .real A` and `kx S .rand A`
is at most the sum of ten terms. For each mode they are the probability
that `redR` wins the second preimage game, the IND-CCA gap of `redB`, the
`DualGame` gap of `redA`, and the `MuGame` gaps of `redB1` and `redC`
against `dp S A`. These are the ten terms of EasyCrypt's
`initiator_key_secrecy`, with gaps measured as `ENNReal.absDiff` of the
probabilities of output `true`.

## What is only in EasyCrypt

The five steps that `Statement.lean` names and does not prove:

| Proposition | EasyCrypt lemmas | What it says |
|---|---|---|
| `HopId` | `id_close`, `bad_spr` | `kx` and `kx1` differ by at most the probability that `redR` wins `spr`. |
| `HopKem` | `lazy_eager`, `kem_close` | Under perfect correctness, `kx1` and the IND-CCA game with the real key against `redB` output `true` equally often. |
| `HopB` | `hopB` | `DualGame(DualIdeal, CA(D))` equals `MuGame(MuReal, CB(D))`. |
| `HopC` | `hopC` | `MuGame(MuIdeal, CB(D))` equals `MuGame(MuReal, CC(D))`. |
| `HopD` | `hopD` | `MuGame(MuIdeal, CC(D))` equals `KSG(Init3, KS3, D)`. |

`HopId` and `HopKem` each restate two EasyCrypt lemmas taken together.
`HopId` is an up-to-bad step whose bad event is a second preimage of the
transport id, followed by the step that hands that event to `R`. `HopKem`
is the eager sampling of the act three encapsulation followed by the
up-to-bad step to the IND-CCA game, whose bad event is a decapsulation
failure; under perfect correctness that event has probability zero, so the
step is an equality here. `KX1(Eager, M, A)` and the bad events themselves
are not restated.

The EasyCrypt proof derives `initiator_key_secrecy` from
`initiator_key_secrecy_delta`, which pays twice the decapsulation failure
probability in place of perfect correctness. That version, and the
correctness game it needs, are not restated here.

The three schedule steps are lazy sampling arguments over the random oracle
tables, each with a table invariant. Proving the five steps here would make
`InitiatorKeySecrecy` a theorem of this workspace; nothing here has
attempted that yet.

## Changes from draft 0

The draft 0 workspace restated the proof of `X1Kmlkem`, where the protected
secret was act one's ML-KEM secret, mixed in under the constant `ck0`. It
had the same three proved steps and five stated ones, `HopKem` and `HopB`
to `HopE`. The port changed them as the EasyCrypt port did.

| Draft 0 | Now | Why |
|---|---|---|
| `ikmPRF`, `ikmSpec`, `ikmReal`, `ikmIdeal`, `ikmQ` | `dualPRF`, `dualSpec`, `dualReal`, `dualIdeal`, `dualQ` | The secret is now mixed in under the chaining key after act two, which the adversary can compute, so the PRF's input includes the salt. |
| `HopKem`, from `kx` | `HopId`, and `HopKem` from `kx1` | EasyCrypt's `hop_kem` is gone. The initiator's transport id check costs a second preimage term, and the IND-CCA step now starts from `KX1`. |
| `HopB` to `HopE`, four schedule steps | `HopB` to `HopD`, three | One chain level fewer: only the chaining keys after acts three and four descend from the secret. Draft 0's `HopD` (`CC` to `CD`) has no counterpart; the new `HopD` ends at the ideal schedule, as `HopE` did. |
| `ks4`, `ks4Prep`, `ksd`, `redD`, `get1` to `get3`, `pre1` to `pre3` | `ks3`, `ks3Prep`, `get3`, `get4`, `pre3`, `pre4`; no `ksd` or `redD` | The schedule calls are now `tk3 s z`, `tk4 s z x` and `fin s z x`, keyed by the salt and the Diffie-Hellman value of act three. |
| `Suite.h0` of the responder's key; `HSState.hR` | `Suite.h0` a constant; `Suite.N`, `TID`, `tid`, `hkdf3`, `hkdfn`, `mixw`, `mixn`; `HSState.pkR`, `HSState.init` | The pre-shared key, the nonce and the transport id check, as `Handshake.ec` has them. |
| `SO.r1Rest`; `SOState.iz`, `ix2`, `rhon`, `rz`, `rx2` | `SO.r3Rest`; `SOState.pkR`, `ct3`, `isalt`, `iz` | The challenge ciphertext moved from act one to act three, so the branch on it moved from the responder's `r1` to its `r3`, and the initiator now names its chain by salt and Diffie-Hellman value. |
| | `spr`, `SprAdversary`, `kx1`, `kx1Body`, `HS1.i2`, `redR`, `preAct1` | New with the transport id and the pre-shared key. |

The proved theorems kept their names. `ikm_lift` and `ikm_query`, two
`simp` lemmas of `HopA.lean`, became `dual_lift` and `dual_query`.

## Relation to the other Lean model

[The Lean model](../lean/README.md) is a functional model of the handshake
on bytes, checked against the Go test vectors. This workspace does not
import it: the games here are written over abstract types, as the EasyCrypt
ones are, and nothing connects the two models yet.
