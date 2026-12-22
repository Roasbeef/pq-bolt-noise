import PqNoiseVCV.Handshake
import PqNoiseVCV.Assumptions

/-!
# The first game step: the initiator checks the key itself

The game `KX1(Lazy, M, A)` and the reduction `R` of
`docs/formal/easycrypt/Secrecy.ec`. `KX1` is `KX` with one change in the
initiator's act two: it goes on only if the static key it received is the
responder's, not merely one with the same transport id. A key that differs
and has the same id is a second preimage, and the game records it in `bw`.
The act is written, as in EasyCrypt, with one test of everything act two
must pass in place of the nested tests of `HS.i2`. The other oracles are
`HS`'s.

EasyCrypt's `Lazy.get` draws the ML-KEM half of the act three encapsulation
when act three is built, if the responder's ML-KEM key parses, and `HS1.i2`
then draws the Diffie-Hellman key pair. On the path where act three is
built the key parses, so the two draws are `hencaps` to the responder's key,
which is how `i2` below writes them. `KX1(Eager, M, A)`, which draws the
ML-KEM half at the start of the game, is not restated here.

`R` is handed the responder's key pair, runs the rest of `KX1`, and returns
what `bw` holds.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

namespace HS1

variable {S}

/-- The initiator reads act two and sends act three, EasyCrypt's `HS1.i2`
with `Lazy`. `bw` is the second preimage recorded so far. -/
def i2 (st : HSState S) (bw : S.PK) (m : S.Act2) :
    ProbComp (Option S.Act3 × HSState S × S.PK) :=
  if st.ist ≠ 0 then pure (none, st, bw) else
  let st := { st with ist := 3 }
  let h := S.mixct st.ih m.1
  let oss := S.hdec st.esk m.1
  let k := S.hkdf st.ick oss
  match oss, S.openpk k.2 0 h m.2.1 with
  | some _, some pk =>
    let h := S.mixcpk h m.2.1
    if !S.open0 k.2 1 h m.2.2 then pure (none, st, bw) else
    let bw := if pk ≠ st.pkR ∧ S.tid pk = S.tid st.pkR then pk else bw
    if !(decide (pk = st.pkR) && S.pkOk st.pkR) then pure (none, st, bw) else do
    let h := S.mixtag h m.2.2
    let es ← S.hencaps st.pkR
    let c3 := S.sealct k.2 2 h es.2
    let h := S.mixcct h c3
    let k3 := S.hkdf k.1 (some es.1)
    let p3 := S.sealpk k3.2 0 h st.pkI
    let h := S.mixcpk h p3
    let t3 := S.seal0 k3.2 1 h
    return (some (c3, p3, t3),
      { st with ick := k3.1, itk := k3.2, ih := S.mixtag h t3, ist := 1 }, bw)
  | _, _ => pure (none, st, bw)

/-- Run an oracle of `HS` on the first part of the state, leaving `bw`
alone. -/
def keep {α : Type} (f : HSState S → ProbComp (α × HSState S)) (st : HSState S × S.PK) :
    ProbComp (α × HSState S × S.PK) := do
  let r ← f st.1
  return (r.1, r.2, st.2)

/-- The handler of the five oracles: `HS`'s, with `i2` replaced. -/
def ops (M : Mode) : QueryImpl (hsSpec S) (StateT (HSState S × S.PK) ProbComp) where
  toFun
    | .r1 m => StateT.mk (keep fun st => HS.r1 st m)
    | .r3 m => StateT.mk (keep fun st => HS.r3 st m)
    | .i2 m => StateT.mk fun st => i2 st.1 st.2 m
    | .i4 m => StateT.mk (keep fun st => HS.i4 M st m)
    | .test => StateT.mk fun st => pure (st.1.key, st)

/-- The full handler: uniform sampling and the five oracles. -/
def impl (M : Mode) :
    QueryImpl (unifSpec + hsSpec S) (StateT (HSState S × S.PK) ProbComp) :=
  (HS.unif (σ := HSState S × S.PK) : QueryImpl unifSpec _) + (ops M : QueryImpl (hsSpec S) _)

end HS1

/-- Everything of `KX1` after the responder's key pair `kR`: the other key
pairs, the nonce, act one and the adversary. It returns the adversary's
output and `bw`, which starts at the responder's public key. -/
def kx1Body (M : Mode) (A : Adversary S) (kR : S.PK × S.SK) : ProbComp (Bool × S.PK) := do
  let kI ← S.hkeygen
  let kE ← S.hkeygen
  let n ← $ᵗ S.N
  let p := S.preAct1 (S.tid kR.1) n
  let h := S.mixpk p.2.1 kE.1
  let c1 := S.seal0 p.2.2 0 h
  let st := HSState.init S kR.2 kI.2 kE.2 kR.1 kI.1 p.1 (S.mixtag h c1)
  let r ← (simulateQ (HS1.impl M) (A.run kR.1 kI.1 kI.2 (n, kE.1, c1) kE.2 kR.2.2)).run
    (st, kR.1)
  return (r.1, r.2.2)

/-- `KX1(Lazy, M, A)`. -/
def kx1 (M : Mode) (A : Adversary S) : ProbComp Bool := do
  let kR ← S.hkeygen
  let r ← kx1Body S M A kR
  return r.1

/-- The reduction to the second preimage game, EasyCrypt's `R`. -/
def redR (M : Mode) (A : Adversary S) : SprAdversary S where
  find pk sk := do
    let r ← kx1Body S M A (pk, sk)
    return r.2

end PqNoise.VCV
