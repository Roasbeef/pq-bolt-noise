import PqNoiseVCV.Handshake
import PqNoiseVCV.Schedule

/-!
# The reductions

The handshake written for the reductions, as in
`docs/formal/easycrypt/Secrecy.ec`, and the reductions themselves.

`SO` is the two sessions again, with two differences from `HS`. No chaining
key that descends from the honest act three ML-KEM secret is held: such a
key is named by the salt and the Diffie-Hellman value mixed in with that
secret, and by the act four secret mixed into it, and every use goes through
the key schedule. The initiator's act three carries the challenge ciphertext
`ct3`, and its act two check compares the received static key with the
responder's, as the first step of the EasyCrypt proof makes it. And the
responder decapsulates the ML-KEM half through an oracle, and only when act
three carries an ML-KEM ciphertext other than `ct3`. `SO` makes these
requests as queries to `Ext S`: uniform sampling, the key schedule and
decapsulation. Each reduction is then a handler of `Ext S` or of its
schedule part, and every game below is a simulation of the one program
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
  /-- The responder's static public key. -/
  pkR : S.PK
  /-- The initiator's static public key, sent in act three. -/
  pkI : S.PK
  /-- The ML-KEM ciphertext of the initiator's act three. -/
  ct3 : S.MCT
  /-- The initiator's chaining key, up to act two. -/
  ick : S.W
  /-- The initiator's hash. -/
  ih : S.H
  /-- The initiator's current handshake key. -/
  itk : S.W
  /-- The initiator's stage. -/
  ist : Nat
  /-- The initiator's transport keys once it has accepted. -/
  key : Option (S.W × S.W)
  /-- The salt under which the initiator mixed in the act three secret. -/
  isalt : S.W
  /-- The Diffie-Hellman value the initiator mixed in at act three. -/
  iz : S.DH
  /-- The responder's chaining key after act two, which is also its salt
  for act three. -/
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

/-- The responder reads act one and sends act two, as `HS.r1`. -/
def r1 (st : SOState S) (m : S.Act1) : OracleComp (Ext S) (Option S.Act2 × SOState S) :=
  if st.rst ≠ 0 then pure (none, st) else
  let st := { st with rst := 3 }
  let p := S.preAct1 (S.tid st.pkR) m.1
  let h := S.mixpk p.2.1 m.2.1
  if !S.open0 p.2.2 0 h m.2.2 then pure (none, st) else
  let h := S.mixtag h m.2.2
  if !S.pkOk m.2.1 then pure (none, st) else do
  let es ← liftM (S.hencaps m.2.1)
  let h := S.mixct h es.2
  let k := S.hkdf p.1 (some es.1)
  let c2 := S.sealpk k.2 0 h st.pkR
  let h := S.mixcpk h c2
  let t2 := S.seal0 k.2 1 h
  return (some (es.2, c2, t2),
    { st with rck := k.1, rtk := k.2, rh := S.mixtag h t2, rst := 1 })

/-- The responder's act four from the hash `h` after the act three
ciphertext and the handshake key `tk` after act three's key derivation.
`next` gives the act four handshake key from the act four secret. -/
def r3Rest (st : SOState S) (m : S.Act3) (h : S.H) (tk : S.W)
    (next : S.SS → OracleComp (Ext S) S.W) :
    OracleComp (Ext S) (Option S.Act4 × SOState S) :=
  match S.openpk tk 0 h m.2.1 with
  | none => pure (none, st)
  | some pk =>
    let h := S.mixcpk h m.2.1
    if !S.open0 tk 1 h m.2.2 then pure (none, st) else
    let h := S.mixtag h m.2.2
    if !S.pkOk pk then pure (none, st) else do
    let es ← liftM (S.hencaps pk)
    let c4 := S.sealct tk 2 h es.2
    let h := S.mixcct h c4
    let tk ← next es.1
    return (some (c4, S.seal0 tk 0 h), { st with rst := 2 })

/-- The responder reads act three. On the initiator's own ML-KEM ciphertext,
whatever Diffie-Hellman half comes with it, it uses the schedule at its own
salt and Diffie-Hellman value. On any other it asks the decapsulation
oracle. -/
def r3 (st : SOState S) (m : S.Act3) : OracleComp (Ext S) (Option S.Act4 × SOState S) :=
  if st.rst ≠ 1 then pure (none, st) else
  let st := { st with rst := 3 }
  match S.openct st.rtk 2 st.rh m.1 with
  | none => pure (none, st)
  | some c =>
    let h := S.mixcct st.rh m.1
    if c.1 = st.ct3 then
      if !S.dpkOk c.2 then pure (none, st) else do
      let z := S.dh st.dskR c.2
      let tk ← ask (.tk3 st.rck z)
      r3Rest st m h tk (fun x => ask (.tk4 st.rck z x))
    else do
      let om ← decaps c.1
      match om with
      | none => pure (none, st)
      | some k =>
        if !S.dpkOk c.2 then pure (none, st) else
        let kk := S.hkdf st.rck (some (k, S.dh st.dskR c.2))
        r3Rest st m h kk.2 (fun x => pure (S.hkdf kk.1 (some x)).2)

/-- The initiator reads act two and sends act three. It goes on only if the
static key it received is the responder's, and then encapsulates the
challenge ciphertext with a fresh Diffie-Hellman key pair, and asks the
schedule for temp_k3 at its salt and Diffie-Hellman value. -/
def i2 (st : SOState S) (m : S.Act2) : OracleComp (Ext S) (Option S.Act3 × SOState S) :=
  if st.ist ≠ 0 then pure (none, st) else
  let st := { st with ist := 3 }
  let h := S.mixct st.ih m.1
  let oss := S.hdec st.esk m.1
  let k := S.hkdf st.ick oss
  match oss, S.openpk k.2 0 h m.2.1 with
  | some _, some pk =>
    let h := S.mixcpk h m.2.1
    if !S.open0 k.2 1 h m.2.2 then pure (none, st) else
    if !(decide (pk = st.pkR) && S.pkOk st.pkR) then pure (none, st) else do
    let h := S.mixtag h m.2.2
    let d ← liftM S.dkg
    let z := S.dh d.2 st.pkR.2
    let c3 := S.sealct k.2 2 h (st.ct3, d.1)
    let h := S.mixcct h c3
    let tk ← ask (.tk3 k.1 z)
    let p3 := S.sealpk tk 0 h st.pkI
    let h := S.mixcpk h p3
    let t3 := S.seal0 tk 1 h
    return (some (c3, p3, t3),
      { st with isalt := k.1, iz := z, itk := tk, ih := S.mixtag h t3, ist := 1 })
  | _, _ => pure (none, st)

/-- The initiator reads act four and, on success, asks the schedule for the
transport keys. -/
def i4 (st : SOState S) (m : S.Act4) : OracleComp (Ext S) (Bool × SOState S) :=
  if st.ist ≠ 1 then pure (false, st) else
  let st := { st with ist := 3 }
  match S.openct st.itk 2 st.ih m.1 with
  | none => pure (false, st)
  | some c =>
    let h := S.mixcct st.ih m.1
    match S.hdec st.skI c with
    | none => pure (false, st)
    | some ss => do
      let tk ← ask (.tk4 st.isalt st.iz ss)
      if !S.open0 tk 0 h m.2 then return (false, st)
      let ks ← ask (.fin st.isalt st.iz ss)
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

/-- Everything after the responder's ML-KEM key pair and the act three
ML-KEM encapsulation: the responder's Diffie-Hellman key pair, the other key
pairs, the nonce, act one, and the adversary, EasyCrypt's `Body`. `pk` is
the responder's ML-KEM public key and `c` the ML-KEM ciphertext of act
three. -/
def body (A : Adversary S) (pk : S.MPK) (c : S.MCT) : OracleComp (Ext S) Bool := do
  let dR ← liftM S.dkg
  let kI ← liftM S.hkeygen
  let kE ← liftM S.hkeygen
  let n ← liftM ($ᵗ S.N : ProbComp S.N)
  let pkR : S.PK := (pk, dR.1)
  let p := S.preAct1 (S.tid pkR) n
  let h := S.mixpk p.2.1 kE.1
  let c1 := S.seal0 p.2.2 0 h
  let st : SOState S :=
    { skI := kI.2, esk := kE.2, dskR := dR.2, pkR := pkR, pkI := kI.1, ct3 := c,
      ick := p.1, ih := S.mixtag h c1, itk := default, ist := 0, key := none,
      isalt := default, iz := default, rck := default, rh := default, rtk := default,
      rst := 0 }
  (simulateQ SO.impl (A.run pkR kI.1 kI.2 (n, kE.1, c1) kE.2 dR.2)).run' st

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
decapsulation itself, refusing the act three ciphertext. -/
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

/-- `KSG(Init3, KS3, D)`: the ideal schedule. -/
def ksgIdeal (M : Mode) (D : KSDist S) : ProbComp Bool :=
  ksg S (pure ()) (fun _ => ks3) M D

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
ciphertext is the ML-KEM half of act three's, and the challenge key takes
the place of the act three ML-KEM secret. -/
def redB (M : Mode) (A : Adversary S) : CCAAdversary S where
  run pk k c :=
    (simulateQ (redBImpl S M k) (body S A pk c)).run' (KV.init S)

/-- The reduction to the first key derivation assumption, EasyCrypt's `CA`. -/
def redA (M : Mode) (D : KSDist S) : OracleComp (dualSpec S) Bool :=
  runKS S M ksx D

/-- The reduction at level one, EasyCrypt's `CB`. -/
def redB1 (M : Mode) (D : KSDist S) : OracleComp (muSpec S) Bool :=
  runKS S M ksb D

/-- The reduction at level two, EasyCrypt's `CC`. -/
def redC (M : Mode) (D : KSDist S) : OracleComp (muSpec S) Bool :=
  runKS S M ksc D

end PqNoise.VCV
