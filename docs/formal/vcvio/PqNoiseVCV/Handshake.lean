import PqNoiseVCV.Suite

/-!
# The KX experiment

The game `KX` of `docs/formal/easycrypt/Handshake.ec`, for the pattern
`X1X1psk0+mlkem`: one initiator session and one responder session, driven by
an adversary that is the network. The adversary is handed both static public
keys, act one, the initiator's static and ephemeral secret keys, and the
Diffie-Hellman half of the responder's static secret key. The one secret it
does not hold is the ML-KEM half of the responder's static secret key. With
the responder's public key it also knows the transport id, and so every
value the pre-shared key puts into the key schedule. It then calls five
oracles in any order and with any messages: `r1` and `r3` for the
responder, `i2` and `i4` for the initiator, and `test` for the initiator's
transport keys once it has accepted.

The game is an `OracleComp` over `unifSpec + hsSpec S`, so the adversary may
also sample uniformly, and the oracles are a stateful handler in
`StateT (HSState S) ProbComp`.

A session state of 3 is an abort, after which the session answers nothing.
The initiator is at 0 waiting for act two, 1 waiting for act four, and 2 once
it has accepted. The responder is at 0 waiting for act one, 1 waiting for
act three, and 2 once it has sent act four. The responder's own split into
transport keys is left out, as in EasyCrypt, since the game never uses it.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- The five oracle calls of the game, with their arguments. -/
inductive Query where
  /-- The responder reads act one and sends act two. -/
  | r1 (m : S.Act1)
  /-- The responder reads act three and sends act four. -/
  | r3 (m : S.Act3)
  /-- The initiator reads act two and sends act three. -/
  | i2 (m : S.Act2)
  /-- The initiator reads act four and accepts or aborts. -/
  | i4 (m : S.Act4)
  /-- The initiator's transport keys, if it has accepted. -/
  | test

/-- The answer type of each oracle call. -/
@[reducible] def Query.Answer : Query S → Type
  | .r1 _ => Option S.Act2
  | .r3 _ => Option S.Act4
  | .i2 _ => Option S.Act3
  | .i4 _ => Bool
  | .test => Option (S.W × S.W)

/-- The oracles of the handshake game. -/
@[reducible] def hsSpec : OracleSpec (Query S) := Query.Answer S

/-- An adversary against the handshake. Its arguments are the responder's
static public key, the initiator's static public key, the initiator's static
secret key, act one, the initiator's ephemeral secret key and the
Diffie-Hellman half of the responder's static secret key. -/
structure Adversary where
  /-- The adversary's program. -/
  run : S.PK → S.PK → S.SK → S.Act1 → S.SK → S.DSK →
    OracleComp (unifSpec + hsSpec S) Bool

/-- The state of the two sessions, as the variables of module `HS`. Values
that a session writes before it reads them start at `default`. -/
structure HSState where
  /-- The responder's static secret key. -/
  skR : S.SK
  /-- The initiator's static secret key. -/
  skI : S.SK
  /-- The initiator's ephemeral secret key. -/
  esk : S.SK
  /-- The responder's static public key. The initiator uses it only through
  its transport id, and the responder sends it in act two. -/
  pkR : S.PK
  /-- The initiator's static public key, sent in act three. -/
  pkI : S.PK
  /-- The initiator's chaining key. -/
  ick : S.W
  /-- The initiator's hash. -/
  ih : S.H
  /-- The initiator's current handshake key. -/
  itk : S.W
  /-- The initiator's stage. -/
  ist : Nat
  /-- The initiator's transport keys once it has accepted. -/
  key : Option (S.W × S.W)
  /-- The responder's chaining key. -/
  rck : S.W
  /-- The responder's hash. -/
  rh : S.H
  /-- The responder's current handshake key. -/
  rtk : S.W
  /-- The responder's stage. -/
  rst : Nat

/-- The state at the start of the game, after the initiator's act one. `ick`
and `ih` are the initiator's chaining key and hash after act one. -/
def HSState.init (skR skI esk : S.SK) (pkR pkI : S.PK) (ick : S.W) (ih : S.H) :
    HSState S :=
  { skR := skR, skI := skI, esk := esk, pkR := pkR, pkI := pkI, ick := ick, ih := ih,
    itk := default, ist := 0, key := none, rck := default, rh := default, rtk := default,
    rst := 0 }

namespace HS

variable {S}

/-- The responder reads act one and sends act two: an `ekem` ciphertext to
the initiator's ephemeral key, and its own static key. -/
def r1 (st : HSState S) (m : S.Act1) : ProbComp (Option S.Act2 × HSState S) :=
  if st.rst ≠ 0 then pure (none, st) else
  let st := { st with rst := 3 }
  let p := S.preAct1 (S.tid st.pkR) m.1
  let h := S.mixpk p.2.1 m.2.1
  if !S.open0 p.2.2 0 h m.2.2 then pure (none, st) else
  let h := S.mixtag h m.2.2
  if !S.pkOk m.2.1 then pure (none, st) else do
  let es ← S.hencaps m.2.1
  let h := S.mixct h es.2
  let k := S.hkdf p.1 (some es.1)
  let c2 := S.sealpk k.2 0 h st.pkR
  let h := S.mixcpk h c2
  let t2 := S.seal0 k.2 1 h
  return (some (es.2, c2, t2),
    { st with rck := k.1, rtk := k.2, rh := S.mixtag h t2, rst := 1 })

/-- The responder reads act three, decapsulates its `skem` ciphertext, and
sends act four: an `skem` ciphertext to the initiator's static key. -/
def r3 (st : HSState S) (m : S.Act3) : ProbComp (Option S.Act4 × HSState S) :=
  if st.rst ≠ 1 then pure (none, st) else
  let st := { st with rst := 3 }
  match S.openct st.rtk 2 st.rh m.1 with
  | none => pure (none, st)
  | some c =>
    let h := S.mixcct st.rh m.1
    match S.hdec st.skR c with
    | none => pure (none, st)
    | some ss =>
      let k := S.hkdf st.rck (some ss)
      match S.openpk k.2 0 h m.2.1 with
      | none => pure (none, st)
      | some pk =>
        let h := S.mixcpk h m.2.1
        if !S.open0 k.2 1 h m.2.2 then pure (none, st) else
        let h := S.mixtag h m.2.2
        if !S.pkOk pk then pure (none, st) else do
        let es ← S.hencaps pk
        let c4 := S.sealct k.2 2 h es.2
        let h := S.mixcct h c4
        let tk := (S.hkdf k.1 (some es.1)).2
        return (some (c4, S.seal0 tk 0 h), { st with rst := 2 })

/-- The initiator reads act two and sends act three. It checks the static
key it received against the transport id before it encapsulates to it. -/
def i2 (st : HSState S) (m : S.Act2) : ProbComp (Option S.Act3 × HSState S) :=
  if st.ist ≠ 0 then pure (none, st) else
  let st := { st with ist := 3 }
  let h := S.mixct st.ih m.1
  match S.hdec st.esk m.1 with
  | none => pure (none, st)
  | some ss =>
    let k := S.hkdf st.ick (some ss)
    match S.openpk k.2 0 h m.2.1 with
    | none => pure (none, st)
    | some pk =>
      let h := S.mixcpk h m.2.1
      if !S.open0 k.2 1 h m.2.2 then pure (none, st) else
      let h := S.mixtag h m.2.2
      if !(decide (S.tid pk = S.tid st.pkR) && S.pkOk pk) then pure (none, st) else do
      let es ← S.hencaps pk
      let c3 := S.sealct k.2 2 h es.2
      let h := S.mixcct h c3
      let k3 := S.hkdf k.1 (some es.1)
      let p3 := S.sealpk k3.2 0 h st.pkI
      let h := S.mixcpk h p3
      let t3 := S.seal0 k3.2 1 h
      return (some (c3, p3, t3),
        { st with ick := k3.1, itk := k3.2, ih := S.mixtag h t3, ist := 1 })

/-- The initiator reads act four and, on success, derives the transport keys.
The mode decides here which pair `test` returns. -/
def i4 (M : Mode) (st : HSState S) (m : S.Act4) : ProbComp (Bool × HSState S) :=
  if st.ist ≠ 1 then pure (false, st) else
  let st := { st with ist := 3 }
  match S.openct st.itk 2 st.ih m.1 with
  | none => pure (false, st)
  | some c =>
    let h := S.mixcct st.ih m.1
    match S.hdec st.skI c with
    | none => pure (false, st)
    | some ss =>
      let k := S.hkdf st.ick (some ss)
      if !S.open0 k.2 0 h m.2 then pure (false, st) else do
      let ks ← M.pick S (S.hkdf k.1 none)
      return (true, { st with key := some ks, ist := 2 })

/-- The handler of the five oracles. -/
def ops (M : Mode) : QueryImpl (hsSpec S) (StateT (HSState S) ProbComp) where
  toFun
    | .r1 m => StateT.mk fun st => r1 st m
    | .r3 m => StateT.mk fun st => r3 st m
    | .i2 m => StateT.mk fun st => i2 st m
    | .i4 m => StateT.mk fun st => i4 M st m
    | .test => StateT.mk fun st => pure (st.key, st)

/-- The adversary's uniform sampling, answered by the game's own coins. -/
def unif {σ : Type} : QueryImpl unifSpec (StateT σ ProbComp) :=
  QueryImpl.ofLift unifSpec (StateT σ ProbComp)

/-- The full handler: uniform sampling and the five oracles. -/
def impl (M : Mode) : QueryImpl (unifSpec + hsSpec S) (StateT (HSState S) ProbComp) :=
  (unif (σ := HSState S) : QueryImpl unifSpec _) + (ops M : QueryImpl (hsSpec S) _)

end HS

/-- The KX game. It samples the three key pairs and the nonce, runs the
initiator's act one, and then runs the adversary against the two sessions.
The initiator opens the connection, so its act one exists before the
adversary acts. -/
def kx (M : Mode) (A : Adversary S) : ProbComp Bool := do
  let kR ← S.hkeygen
  let kI ← S.hkeygen
  let kE ← S.hkeygen
  let n ← $ᵗ S.N
  let p := S.preAct1 (S.tid kR.1) n
  let h := S.mixpk p.2.1 kE.1
  let c1 := S.seal0 p.2.2 0 h
  let st := HSState.init S kR.2 kI.2 kE.2 kR.1 kI.1 p.1 (S.mixtag h c1)
  (simulateQ (HS.impl M) (A.run kR.1 kI.1 kI.2 (n, kE.1, c1) kE.2 kR.2.2)).run' st

end PqNoise.VCV
