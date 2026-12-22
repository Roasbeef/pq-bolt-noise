import PqNoiseVCV.Handshake
import PqNoiseVCV.Schedule

/-!
# The reductions

The handshake written for the reductions, as in
`docs/formal/easycrypt/Secrecy.ec`, and the reductions themselves.

`SO` is the two sessions again, with two differences from `HS`. No chaining
key that descends from the honest act one ML-KEM secret is held: such a key
is named by the Diffie-Hellman value mixed in with that secret and by the
later secrets mixed into it, and every use goes through the key schedule.
And the responder decapsulates the ML-KEM half through an oracle, and only
when act one carries an ML-KEM ciphertext other than the initiator's. `SO`
makes these requests as queries to `Ext S`: uniform sampling, the key
schedule and decapsulation. Each reduction is then a handler of `Ext S` or of
its schedule part, and every game below is a simulation of the one program
`body`.

`dp` is EasyCrypt's `DP`: the handshake as a program over the key schedule
alone, which makes the responder's ML-KEM key pair itself. Unlike EasyCrypt,
`dp` does not depend on the mode, since `withPick` puts the mode into the
schedule.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- What the handshake of the reductions may ask: uniform sampling, the key
schedule and the decapsulation oracle. -/
abbrev Ext := unifSpec + ksSpec S + decSpec S

/-- A program over the key schedule, EasyCrypt's `KSDist`. -/
abbrev KSDist := OracleComp (unifSpec + ksSpec S) Bool

/-- The state of `SO`. -/
structure SOState where
  /-- The initiator's static secret key. -/
  skI : S.SK
  /-- The initiator's ephemeral secret key. -/
  esk : S.SK
  /-- The Diffie-Hellman half of the responder's static secret key. -/
  dskR : S.DSK
  /-- The initiator's static public key, sent in act three. -/
  pkI : S.PK
  /-- The ML-KEM ciphertext of the initiator's act one. -/
  ct1 : S.MCT
  /-- The responder's hash after initialization. -/
  hR : S.H
  /-- The Diffie-Hellman value the initiator mixed in at act one. -/
  iz : S.DH
  /-- The shared secret the initiator mixed in at act two. -/
  ix2 : S.SS
  /-- The initiator's hash. -/
  ih : S.H
  /-- The initiator's current handshake key. -/
  itk : S.W
  /-- The initiator's stage. -/
  ist : Nat
  /-- The initiator's transport keys once it has accepted. -/
  key : Option (S.W × S.W)
  /-- Whether the responder is on a chain of the honest act one ML-KEM secret. -/
  rhon : Bool
  /-- The Diffie-Hellman value the responder mixed in at act one, on the honest chain. -/
  rz : S.DH
  /-- The shared secret the responder mixed in at act two, on the honest chain. -/
  rx2 : S.SS
  /-- The responder's chaining key, off the honest chain. -/
  rck : S.W
  /-- The responder's hash. -/
  rh : S.H
  /-- The responder's current handshake key. -/
  rtk : S.W
  /-- The responder's stage. -/
  rst : Nat

namespace SO

variable {S}

/-- A call to the key schedule. -/
def ask (q : KSQ S) : OracleComp (Ext S) ((ksSpec S).Range q) :=
  query (spec := Ext S) (Sum.inl (Sum.inr q))

/-- A call to the decapsulation oracle. -/
def decaps (c : S.MCT) : OracleComp (Ext S) (Option S.W) :=
  query (spec := Ext S) (Sum.inr c)

/-- The responder's act two from the hash `h` after act one and the handshake
key `tk` after act one, once act one has been read. -/
def r1Rest (st : SOState S) (m : S.Act1) (h : S.H) (tk : S.W)
    (next : S.SS → OracleComp (Ext S) S.W) (upd : S.SS → S.W → SOState S → SOState S) :
    OracleComp (Ext S) (Option S.Act2 × SOState S) :=
  let h := S.mixct h m.2.1
  if !S.open0 tk 0 h m.2.2 then pure (none, st) else
  let h := S.mixtag h m.2.2
  if !S.pkOk m.1 then pure (none, st) else do
  let es ← liftM (S.hencaps m.1)
  let h := S.mixct h es.2
  let tk ← next es.1
  let c2 := S.seal0 tk 0 h
  return (some (es.2, c2), upd es.1 tk { st with rtk := tk, rh := S.mixtag h c2, rst := 1 })

/-- The responder reads act one. On the initiator's own ML-KEM ciphertext it
is on a chain of the honest secret and uses the schedule at its own
Diffie-Hellman value. On any other it asks the decapsulation oracle. -/
def r1 (st : SOState S) (m : S.Act1) : OracleComp (Ext S) (Option S.Act2 × SOState S) :=
  if st.rst ≠ 0 then pure (none, st) else
  let st := { st with rst := 3 }
  let h := S.mixpk st.hR m.1
  if m.2.1.1 = st.ct1 then
    if !S.dpkOk m.2.1.2 then pure (none, st) else do
    let z := S.dh st.dskR m.2.1.2
    let tk ← ask (.tk1 z)
    r1Rest st m h tk (fun x2 => ask (.tk2 z x2))
      (fun x2 _ st => { st with rhon := true, rz := z, rx2 := x2 })
  else do
    let oms ← decaps m.2.1.1
    match oms with
    | none => pure (none, st)
    | some k =>
      if !S.dpkOk m.2.1.2 then pure (none, st) else
      let k1 := S.hkdf S.ck0 (some (k, S.dh st.dskR m.2.1.2))
      r1Rest st m h k1.2 (fun x2 => pure (S.hkdf k1.1 (some x2)).2)
        (fun x2 _ st => { st with rhon := false, rck := (S.hkdf k1.1 (some x2)).1 })

/-- The responder reads act three and sends act four. -/
def r3 (st : SOState S) (m : S.Act3) : OracleComp (Ext S) (Option S.Act4 × SOState S) :=
  if st.rst ≠ 1 then pure (none, st) else
  let st := { st with rst := 3 }
  match S.openpk st.rtk 1 st.rh m.1 with
  | none => pure (none, st)
  | some pk =>
    let h := S.mixcpk st.rh m.1
    if !S.open0 st.rtk 2 h m.2 then pure (none, st) else
    let h := S.mixtag h m.2
    if !S.pkOk pk then pure (none, st) else do
    let es ← liftM (S.hencaps pk)
    let c4 := S.sealct st.rtk 3 h es.2
    let h := S.mixcct h c4
    let tk ← if st.rhon then ask (.tk3 st.rz st.rx2 es.1)
      else pure (S.hkdf st.rck (some es.1)).2
    return (some (c4, S.seal0 tk 0 h), { st with rst := 2 })

/-- The initiator reads act two and sends act three. -/
def i2 (st : SOState S) (m : S.Act2) : OracleComp (Ext S) (Option S.Act3 × SOState S) :=
  if st.ist ≠ 0 then pure (none, st) else
  let st := { st with ist := 3 }
  let h := S.mixct st.ih m.1
  match S.hdec st.esk m.1 with
  | none => pure (none, st)
  | some ss => do
    let tk ← ask (.tk2 st.iz ss)
    if !S.open0 tk 0 h m.2 then return (none, st)
    let h := S.mixtag h m.2
    let c3 := S.sealpk tk 1 h st.pkI
    let h := S.mixcpk h c3
    let t3 := S.seal0 tk 2 h
    return (some (c3, t3), { st with ix2 := ss, itk := tk, ih := S.mixtag h t3, ist := 1 })

/-- The initiator reads act four and, on success, asks the schedule for the
transport keys. -/
def i4 (st : SOState S) (m : S.Act4) : OracleComp (Ext S) (Bool × SOState S) :=
  if st.ist ≠ 1 then pure (false, st) else
  let st := { st with ist := 3 }
  match S.openct st.itk 3 st.ih m.1 with
  | none => pure (false, st)
  | some c =>
    let h := S.mixcct st.ih m.1
    match S.hdec st.skI c with
    | none => pure (false, st)
    | some ss => do
      let tk ← ask (.tk3 st.iz st.ix2 ss)
      if !S.open0 tk 0 h m.2 then return (false, st)
      let ks ← ask (.fin st.iz st.ix2 ss)
      return (true, { st with key := some ks, ist := 2 })

/-- The handler of the five oracles. -/
def ops : QueryImpl (hsSpec S) (StateT (SOState S) (OracleComp (Ext S))) where
  toFun
    | .r1 m => StateT.mk fun st => r1 st m
    | .r3 m => StateT.mk fun st => r3 st m
    | .i2 m => StateT.mk fun st => i2 st m
    | .i4 m => StateT.mk fun st => i4 st m
    | .test => StateT.mk fun st => pure (st.key, st)

/-- The full handler: the adversary's uniform sampling and the five oracles. -/
def impl : QueryImpl (unifSpec + hsSpec S) (StateT (SOState S) (OracleComp (Ext S))) :=
  (QueryImpl.ofLift unifSpec (StateT (SOState S) (OracleComp (Ext S))) :
    QueryImpl unifSpec _) + (ops : QueryImpl (hsSpec S) _)

end SO

/-- Everything after the responder's ML-KEM key pair and the act one ML-KEM
encapsulation: the other key pairs, the rest of act one, and the adversary,
EasyCrypt's `Body`. `pk` is the responder's ML-KEM public key and `c` the
ML-KEM ciphertext of act one. -/
def body (A : Adversary S) (pk : S.MPK) (c : S.MCT) : OracleComp (Ext S) Bool := do
  let dR ← liftM S.dkg
  let d1 ← liftM S.dkg
  let kI ← liftM S.hkeygen
  let kE ← liftM S.hkeygen
  let pkR : S.PK := (pk, dR.1)
  let iz := S.dh d1.2 dR.1
  let hR := S.h0 pkR
  let tk ← SO.ask (.tk1 iz)
  let h := S.mixct (S.mixpk hR kE.1) (c, d1.1)
  let c1 := S.seal0 tk 0 h
  let st : SOState S :=
    { skI := kI.2, esk := kE.2, dskR := dR.2, pkI := kI.1, ct1 := c, hR := hR,
      iz := iz, ix2 := default, ih := S.mixtag h c1, itk := default, ist := 0,
      key := none, rhon := false, rz := default, rx2 := default, rck := default,
      rh := default, rtk := default, rst := 0 }
  (simulateQ SO.impl (A.run pkR kI.1 kI.2 (kE.1, (c, d1.1), c1) kE.2 dR.2)).run' st

/-- Uniform sampling, answered by lifting a uniform draw into `n`. -/
def unifVia (n : Type → Type) [MonadLiftT ProbComp n] : QueryImpl unifSpec n where
  toFun q := liftM (query (spec := unifSpec) q : ProbComp _)

/-- Every query of a program over the key schedule passed on unchanged. -/
def ksPass : QueryImpl (ksSpec S) (OracleComp (unifSpec + ksSpec S)) where
  toFun q := query (spec := unifSpec + ksSpec S) (Sum.inr q)

/-- The handler `dp` runs `body` with: uniform sampling and the key schedule
passed on, and decapsulation under `sk` refusing `c`. -/
def dpImpl (sk : S.MSK) (c : S.MCT) : QueryImpl (Ext S) (OracleComp (unifSpec + ksSpec S)) :=
  (unifVia (OracleComp (unifSpec + ksSpec S)) : QueryImpl unifSpec _) + ksPass S +
    ((decImpl S sk c).liftTarget (OracleComp (unifSpec + ksSpec S)) : QueryImpl (decSpec S) _)

/-- The handshake over the key schedule alone, EasyCrypt's `DP`. It makes
the responder's ML-KEM key pair itself, encapsulates to it, and answers
decapsulation itself, refusing the act one ciphertext. -/
def dp (A : Adversary S) : KSDist S := do
  let kp ← liftM S.kg
  let e ← liftM (S.enc kp.1)
  simulateQ (dpImpl S kp.2 e.2) (body S A kp.1 e.2)

/-- The handler of a program over the key schedule: uniform sampling, and the
schedule `sched` with the mode applied to `fin`. -/
def ksImpl {n : Type → Type} [Monad n] [MonadLiftT ProbComp n] (M : Mode)
    (sched : QueryImpl (ksSpec S) (StateT (KV S) n)) :
    QueryImpl (unifSpec + ksSpec S) (StateT (KV S) n) :=
  (unifVia (StateT (KV S) n) : QueryImpl unifSpec _) + withPick M sched

/-- Run a program over the key schedule against the schedule `sched` with the
mode applied to `fin`, from the initial schedule state. Every reduction to a
key derivation assumption is this, with its own schedule. -/
def runKS {n : Type → Type} [Monad n] [MonadLiftT ProbComp n] (M : Mode)
    (sched : QueryImpl (ksSpec S) (StateT (KV S) n)) (D : KSDist S) : n Bool :=
  (simulateQ (ksImpl S M sched) D).run' (KV.init S)

/-- The game `KSG(I, S, D)` with the mode applied to `fin`. The schedule is
`sched x` for `x` drawn by `init`; the real schedule draws its ML-KEM
secret this way. -/
def ksg {X : Type} (init : ProbComp X) (sched : X → QueryImpl (ksSpec S) (StateT (KV S) ProbComp))
    (M : Mode) (D : KSDist S) : ProbComp Bool := do
  let x ← init
  runKS S M (sched x) D

/-- `KSG(Init0, KSa, D)`: the real schedule from a uniform ML-KEM secret. -/
def ksgReal (M : Mode) (D : KSDist S) : ProbComp Bool :=
  ksg S ($ᵗ S.W) ksa M D

/-- `KSG(Init4, KS4, D)`: the ideal schedule. -/
def ksgIdeal (M : Mode) (D : KSDist S) : ProbComp Bool :=
  ksg S (pure ()) (fun _ => ks4) M D

/-- The handler of `redB`: the schedule is the real one keyed by the
challenge key, and decapsulation is passed to the IND-CCA game. -/
def redBImpl (M : Mode) (k : S.W) :
    QueryImpl (Ext S) (StateT (KV S) (OracleComp (unifSpec + decSpec S))) :=
  (unifVia (StateT (KV S) (OracleComp (unifSpec + decSpec S))) : QueryImpl unifSpec _) +
    (withPick M (ksa (m := OracleComp (unifSpec + decSpec S)) k) : QueryImpl (ksSpec S) _) +
    ((QueryImpl.ofLift (decSpec S) (OracleComp (unifSpec + decSpec S))).liftTarget
      (StateT (KV S) (OracleComp (unifSpec + decSpec S))) : QueryImpl (decSpec S) _)

/-- The reduction to the IND-CCA game, EasyCrypt's `B`. The challenge public
key is the ML-KEM half of the responder's static key, the challenge
ciphertext is the ML-KEM half of act one's, and the challenge key takes the
place of the act one ML-KEM secret. -/
def redB (M : Mode) (A : Adversary S) : CCAAdversary S where
  run pk k c :=
    (simulateQ (redBImpl S M k) (body S A pk c)).run' (KV.init S)

/-- The reduction to the first key derivation assumption, EasyCrypt's `CA`. -/
def redA (M : Mode) (D : KSDist S) : OracleComp (ikmSpec S) Bool :=
  runKS S M ksx D

/-- The reduction at level one, EasyCrypt's `CB`. -/
def redB1 (M : Mode) (D : KSDist S) : OracleComp (muSpec S) Bool :=
  runKS S M ksb D

/-- The reduction at level two, EasyCrypt's `CC`. -/
def redC (M : Mode) (D : KSDist S) : OracleComp (muSpec S) Bool :=
  runKS S M ksc D

/-- The reduction at level three, EasyCrypt's `CD`. -/
def redD (M : Mode) (D : KSDist S) : OracleComp (muSpec S) Bool :=
  runKS S M ksd D

end PqNoise.VCV
