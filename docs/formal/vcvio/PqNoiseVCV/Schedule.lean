import PqNoiseVCV.Assumptions

/-!
# The key schedule from act three on

As in `docs/formal/easycrypt/Schedule.ec`, every chaining key the game cares
about descends from the act three ML-KEM secret, mixed in under some salt
with some Diffie-Hellman value. The salt is the chaining key after act two,
which the adversary can compute, since everything mixed in before act three
is public to it. The reductions never hold such a key. They ask a key
schedule for a handshake key or for the transport keys, and name the
chaining key they mean by the salt `s` and the Diffie-Hellman value `z` of
act three and by the shared secret `x` of act four:

| Call | Value |
|---|---|
| `tk3 s z` | temp_k3 |
| `tk4 s z x` | temp_k4 |
| `fin s z x` | the transport keys, HKDF(ck, zero) |

`fin` gives the transport keys on its first call only; later calls return a
fresh uniform pair in every schedule. A schedule is a stateful handler of
`ksSpec`, generic in its base monad where it makes no oracle queries of its
own. The state of every schedule is `KV`: the flag for `fin` and the two
tables of handshake keys that have become independent uniform values. The
ML-KEM secret of the real schedule is a parameter rather than state.

`withPick` applies a `Mode` to the answer of `fin`. In EasyCrypt the
initiator calls `S.fin` and then `M.pick` on its result, with nothing in
between; here the same two steps run inside the schedule's answer, so that
the program that drives the schedule does not depend on the mode.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- The calls of the key schedule. -/
inductive KSQ where
  /-- temp_k3 under the salt and the Diffie-Hellman value of act three. -/
  | tk3 (s : S.W) (z : S.DH)
  /-- temp_k4. -/
  | tk4 (s : S.W) (z : S.DH) (x : S.SS)
  /-- The transport keys. -/
  | fin (s : S.W) (z : S.DH) (x : S.SS)

/-- The answer type of each schedule call. -/
@[reducible] def KSQ.Answer : KSQ S → Type
  | .tk3 _ _ => S.W
  | .tk4 _ _ _ => S.W
  | .fin _ _ _ => S.W × S.W

/-- The key schedule interface, EasyCrypt's `KS`. -/
@[reducible] def ksSpec : OracleSpec (KSQ S) := KSQ.Answer S

/-- The state every schedule draws on, EasyCrypt's `KV` without the ML-KEM
secret. -/
structure KV where
  /-- Whether `fin` has given the transport keys. -/
  fdone : Bool
  /-- temp_k3 values that are independent uniform values. -/
  t3 : S.W × S.DH → Option S.W
  /-- temp_k4 values that are independent uniform values. -/
  t4 : S.W × S.DH × S.SS → Option S.W

/-- The initial state: `fin` not yet called and every table empty. -/
def KV.init : KV S := ⟨false, fun _ => none, fun _ => none⟩

/-- A fresh uniform pair, sampled as two halves. -/
def fresh : ProbComp (S.W × S.W) := Mode.pick S .rand default

variable {S}
variable {m : Type → Type} [Monad m] [MonadLiftT ProbComp m]

/-- The real schedule from the ML-KEM secret `k`, EasyCrypt's `KSa`. -/
def ksa (k : S.W) : QueryImpl (ksSpec S) (StateT (KV S) m) where
  toFun
    | .tk3 s z => pure (S.hkdf s (some (k, z))).2
    | .tk4 s z x => pure (S.hkdf (S.hkdf s (some (k, z))).1 (some x)).2
    | .fin s z x => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        return S.hkdf (S.hkdf (S.hkdf s (some (k, z))).1 (some x)).1 none

/-- The answer of `fin`, followed by the mode's pick. -/
def withPick {σ : Type} (M : Mode) (sched : QueryImpl (ksSpec S) (StateT σ m)) :
    QueryImpl (ksSpec S) (StateT σ m) where
  toFun
    | .fin s z x => do
      let ks ← sched (.fin s z x)
      liftM (M.pick S ks)
    | q => sched q

/-! ## Stored uniform handshake keys -/

/-- temp_k3 for `(s, z)`, sampled and stored on first use after the action
`pre`, which a reduction uses for its throwaway query. -/
def get3 (pre : S.W → S.DH → m Unit) (s : S.W) (z : S.DH) : StateT (KV S) m S.W := do
  match (← get).t3 (s, z) with
  | some t => pure t
  | none => do
    liftM (pre s z)
    let t ← liftM ($ᵗ S.W : ProbComp S.W)
    modify fun st => { st with t3 := Function.update st.t3 (s, z) (some t) }
    return t

/-- temp_k4 for `(s, z, x)`, as `get3`. -/
def get4 (pre : S.W → S.DH → S.SS → m Unit) (s : S.W) (z : S.DH) (x : S.SS) :
    StateT (KV S) m S.W := do
  match (← get).t4 (s, z, x) with
  | some t => pure t
  | none => do
    liftM (pre s z x)
    let t ← liftM ($ᵗ S.W : ProbComp S.W)
    modify fun st => { st with t4 := Function.update st.t4 (s, z, x) (some t) }
    return t

/-- What the ideal schedule's `fin` does before it draws the fresh pair: on
the first call it sets the flag and fixes the two handshake keys. -/
def ks3Prep (s : S.W) (z : S.DH) (x : S.SS) : StateT (KV S) m Unit := do
  let st ← get
  if !st.fdone then do
    set { st with fdone := true }
    let _ ← get3 (fun _ _ => pure ()) s z
    let _ ← get4 (fun _ _ _ => pure ()) s z x

/-- The ideal schedule, EasyCrypt's `KS3`. Every handshake key is an
independent uniform value fixed on first use, and the transport keys are a
fresh uniform pair. -/
def ks3 : QueryImpl (ksSpec S) (StateT (KV S) m) where
  toFun
    | .tk3 s z => get3 (fun _ _ => pure ()) s z
    | .tk4 s z x => do
      let _ ← get3 (fun _ _ => pure ()) s z
      get4 (fun _ _ _ => pure ()) s z x
    | .fin s z x => do
      ks3Prep s z x
      liftM (fresh S)

/-! ## The schedules of the reductions -/

section Reductions

variable (S)

/-- A query to the first assumption's oracle. -/
def dualQ (s : S.W) (z : S.DH) : OracleComp (dualSpec S) (S.W × S.W) :=
  query (spec := dualSpec S) (Sum.inr (s, z))

/-- A query to the multi-key oracle. -/
def muQ (i : Idx S) (x : Option S.SS) : OracleComp (muSpec S) (S.W × S.W) :=
  query (spec := muSpec S) (Sum.inr (i, x))

variable {S}

/-- Level zero, EasyCrypt's `KSx`: the key derivation of act three is asked
of the `DualGame` oracle at the salt and the Diffie-Hellman value. -/
def ksx : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (dualSpec S))) where
  toFun
    | .tk3 s z => do
      let v ← liftM (dualQ S s z)
      return v.2
    | .tk4 s z x => do
      let v ← liftM (dualQ S s z)
      return (S.hkdf v.1 (some x)).2
    | .fin s z x => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let v ← liftM (dualQ S s z)
        return S.hkdf (S.hkdf v.1 (some x)).1 none

/-- The throwaway query of level one. It makes the multi-key oracle sample
the key for `((s, z), [])` at the zero-length input, which the schedule
never asks under that key. -/
def pre3 (s : S.W) (z : S.DH) : OracleComp (muSpec S) Unit := do
  let _ ← muQ S ((s, z), []) none

/-- The throwaway query of level two, at a fixed input, since the split is
the one use of the zero-length input under the key for `((s, z), [x])`. -/
def pre4 (s : S.W) (z : S.DH) (x : S.SS) : OracleComp (muSpec S) Unit := do
  let _ ← muQ S ((s, z), [x]) (some default)

/-- Level one, EasyCrypt's `KSb`: temp_k3 is stored uniform, and HKDF under
the chaining key after act three is asked of the multi-key oracle at index
`((s, z), [])`. -/
def ksb : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (muSpec S))) where
  toFun
    | .tk3 s z => get3 pre3 s z
    | .tk4 s z x => do
      let _ ← get3 pre3 s z
      let v ← liftM (muQ S ((s, z), []) (some x))
      return v.2
    | .fin s z x => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let _ ← get3 pre3 s z
        let v ← liftM (muQ S ((s, z), []) (some x))
        return S.hkdf v.1 none

/-- Level two, EasyCrypt's `KSc`: temp_k4 is stored uniform too, and the
final split is asked at index `((s, z), [x])`. -/
def ksc : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (muSpec S))) where
  toFun
    | .tk3 s z => get3 (fun _ _ => pure ()) s z
    | .tk4 s z x => do
      let _ ← get3 (fun _ _ => pure ()) s z
      get4 pre4 s z x
    | .fin s z x => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let _ ← get3 (fun _ _ => pure ()) s z
        let _ ← get4 pre4 s z x
        liftM (muQ S ((s, z), [x]) none)

end Reductions

end PqNoise.VCV
