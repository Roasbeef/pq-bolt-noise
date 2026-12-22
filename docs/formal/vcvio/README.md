# The EasyCrypt games in VCVio

This workspace restates the games of the [EasyCrypt proof](../easycrypt/README.md)
in Lean 4 with [VCVio](https://github.com/Verified-zkEVM/VCVio/tree/a67dc14a18c8fb0327b8d23d7207652d5f318c29),
and proves three of that proof's eight game steps again. The other five are
stated and not proved here. The target statement, initiator key secrecy, is
proved here only from those five as hypotheses.

Nothing here is a proof that the protocol is secure. The EasyCrypt proof is
the checked proof of the statement; this workspace checks parts of it a
second time, in a different tool, on games written a second time. Like the
EasyCrypt proof, every result here is a reduction: it bounds one game by
others and says nothing about whether ML-KEM or HKDF meet the assumptions.

## Building

`make vcvio` from the repository root runs `lake build` here. It is not
part of `make check`. The workspace pins Lean 4.36.0 and the same VCVio
commit as libp521's `lean-vcv` workspace, and `lake-manifest.json` is that
workspace's manifest with the package renamed, so the two resolve to the
same Mathlib and VCVio revisions. The dependencies were not fetched for
this workspace: `.lake/packages` was copied from libp521's built
`lean-vcv/.lake/packages` with `cp -c -R`, which makes copy-on-write clones
on APFS. On another machine, `lake exe cache get` fetches the Mathlib cache
and `lake build` builds the rest.

With the dependencies built, building this workspace's own modules (the
ten files under `PqNoiseVCV/` and the root) from an empty `.lake/build`
took 30.7 seconds of wall time on 2026-12-21, measured with
`time -p make vcvio`. A few VCVio modules
that libp521 does not import, among them its PRF and KEM files, were built
here once before that and were not timed.

`PqNoiseVCV/Axioms.lean` fails the build if any listed theorem depends on
an axiom other than `propext`, `Classical.choice` and `Quot.sound`. A
`sorry` would appear there as `sorryAx`. The build prints the axioms of each
listed theorem; on 2026-12-21 all thirteen showed exactly those three.

## What is modelled

The model follows `Handshake.ec`, `Schedule.ec` and `Secrecy.ec`, and the
names say which EasyCrypt module each definition restates.

| File | What it holds | EasyCrypt |
|---|---|---|
| `Suite.lean` | `Suite`: the abstract ML-KEM half, Diffie-Hellman half, HKDF, hash and AEAD; the hybrid KEM; `Mode`. | `Handshake.ec` types and ops, `HK`, `RealKey`, `RandKey` |
| `Handshake.lean` | `hsSpec`, `Adversary`, the five oracles, `kx`. | `HS`, `KX` |
| `Assumptions.lean` | `indCCA`, `ikmReal` and `ikmIdeal`, `muReal` and `muIdeal`. | `IND_CCA_P`, `IkmGame`, `MuGame` |
| `Schedule.lean` | `ksSpec`, `KV`, the schedules `ksa`, `ks4`, `ksx`, `ksb`, `ksc`, `ksd`, and `withPick`. | `KS`, `KV`, `KSa`, `KS4`, `KSx`, `KSb`, `KSc`, `KSd` |
| `Reduction.lean` | `SO`, `body`, `dp`, `ksg`, and the reductions `redB`, `redA`, `redB1`, `redC`, `redD`. | `SO`, `Body`, `DP`, `KSG`, `B`, `CA`, `CB`, `CC`, `CD` |
| `Final.lean` | `hop_final`. | `hop_final` |
| `HopA.lean` | `hopA`. | `hopA` |
| `HopSched.lean` | `hop_sched`. | `hop_sched` |
| `Statement.lean` | `InitiatorKeySecrecy`, the five unproved steps as propositions, and the theorem that derives the first from the others. | `initiator_key_secrecy` |
| `Axioms.lean` | The axiom check. | |

The KX game has one initiator session and one responder session. The
adversary is handed both static public keys, act one, the initiator's
static and ephemeral secret keys, and the Diffie-Hellman half of the
responder's static secret key, and then calls `r1`, `r3`, `i2`, `i4` and
`test` in any order with any messages, as in EasyCrypt. It may also sample
uniformly: its type is `OracleComp (unifSpec + hsSpec S) Bool`, and the
oracles are a stateful handler. All 32-byte values are one type `W` with a
uniform distribution; nothing depends on its size. The hash and the AEAD
are functions with no assumption on them.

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
* `IkmGame` is VCVio's `PRFScheme` experiment with a uniform key, and its
  ideal side, like `MuGame`'s, is VCVio's lazy random oracle. A 64-byte
  answer is VCVio's uniform pair, which samples the two halves
  independently as EasyCrypt does.
* The real schedule takes the ML-KEM secret as a parameter, so `KSG` draws
  it with an `init` computation instead of storing it in `KV`.
* Session values that EasyCrypt leaves at `witness` start at `default`, and
  `HS` does not keep `ct1`, which no oracle of `HS` reads.
* The KEM decapsulation `dec` is deterministic and the encapsulation and key
  generations are `ProbComp`, which never fail. EasyCrypt allows
  sub-distributions; VCVio's `ProbComp` is lossless.

## What is proved here

Each of these is checked by `lake build` and listed in `Axioms.lean`. All but
`initiator_key_secrecy_of_hops` have no hypotheses beyond the suite; that one
takes the five unproved steps as hypotheses, as its row says.

| Theorem | Statement |
|---|---|
| `hop_final` | For every program `D` over the key schedule, `ksgIdeal S .real D =ᵈ ksgIdeal S .rand D`: under the ideal schedule, the real transport keys and a fresh uniform pair give the same output distribution. |
| `hopA` | For every mode and every `D`, `ksgReal S M D = ikmReal S (redA S M D)`, an equality of computations: the real schedule from a uniform ML-KEM secret is the reduction `redA` against the real `IkmGame` oracle. |
| `hop_sched` | For every mode and adversary, `indCCA S true (redB S M A) =ᵈ ksgReal S M (dp S A)`: with a uniform key in place of the act one ML-KEM secret, the IND-CCA reduction is the handshake over the real schedule. |
| `initiator_key_secrecy_of_hops` | `HopKem S → HopB S → HopC S → HopD S → HopE S → InitiatorKeySecrecy S`. |

`InitiatorKeySecrecy S` says: if the ML-KEM half is perfectly correct, then
for every adversary `A`, the gap between `kx S .real A` and `kx S .rand A`
is at most the sum of ten terms, which for each mode are the IND-CCA gap of
`redB` and the four key derivation gaps of `redA`, `redB1`, `redC` and
`redD` against `dp S A`. These are the ten terms of EasyCrypt's
`initiator_key_secrecy`, with gaps measured as `ENNReal.absDiff` of the
probabilities of output `true`.

## What is only in EasyCrypt

The five steps that `Statement.lean` names and does not prove.

| Proposition | EasyCrypt lemma | What it says |
|---|---|---|
| `HopKem` | `hop_kem` | Under perfect correctness, `kx` and the IND-CCA game with the real key against `redB` output `true` equally often. |
| `HopB` | `hopB` | `IkmGame(IkmIdeal, CA(D))` equals `MuGame(MuReal, CB(D))`. |
| `HopC` | `hopC` | `MuGame(MuIdeal, CB(D))` equals `MuGame(MuReal, CC(D))`. |
| `HopD` | `hopD` | `MuGame(MuIdeal, CC(D))` equals `MuGame(MuReal, CD(D))`. |
| `HopE` | `hopE` | `MuGame(MuIdeal, CD(D))` equals `KSG(Init4, KS4, D)`. |

`hop_kem` is the step that relates the handshake as the spec runs it to the
handshake written over a key schedule; it needs an invariant between the
chaining keys `HS` holds and the names `SO` uses for them, under the
correctness hypothesis. The four schedule steps are lazy sampling arguments
over the random oracle tables, each with a table invariant. Proving them
here would make `InitiatorKeySecrecy` a theorem of this workspace; nothing
here has attempted that yet.

The EasyCrypt proof also has `initiator_key_secrecy_delta`, the version with
a decapsulation failure rate in place of perfect correctness. It is not
restated here.

## Relation to the other Lean model

[The Lean model](../lean/README.md) is a functional model of the handshake
on bytes, checked against the Go test vectors. This workspace does not
import it: the games here are written over abstract types, as the EasyCrypt
ones are, and nothing connects the two models yet.
