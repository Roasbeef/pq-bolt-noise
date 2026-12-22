import PqNoiseVCV.Assumptions

/-!
# The key schedule from act one on

As in `docs/formal/easycrypt/Schedule.ec`, every chaining key the game cares
about descends from the act one ML-KEM secret, mixed with a Diffie-Hellman
value. The reductions never hold such a key. They ask a key schedule for a
handshake key or for the transport keys, and name the chaining key they mean
by the Diffie-Hellman value `z` of act one and the shared secrets mixed in
later:

| Call | Value |
|---|---|
| `tk1 z` | temp_k1 |
| `tk2 z x2` | temp_k2 |
| `tk3 z x2 x3` | temp_k3 |
| `fin z x2 x3` | the transport keys, HKDF(ck, zero) |

`fin` gives the transport keys on its first call only; later calls return a
fresh uniform pair in every schedule. A schedule is a stateful handler of
`ksSpec`, generic in its base monad where it makes no oracle queries of its
own. The state of every schedule is `KV`: the flag for `fin` and the three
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
  /-- temp_k1 under the Diffie-Hellman value of act one. -/
  | tk1 (z : S.DH)
  /-- temp_k2. -/
  | tk2 (z : S.DH) (x2 : S.SS)
  /-- temp_k3. -/
  | tk3 (z : S.DH) (x2 x3 : S.SS)
  /-- The transport keys. -/
  | fin (z : S.DH) (x2 x3 : S.SS)

/-- The answer type of each schedule call. -/
@[reducible] def KSQ.Answer : KSQ S → Type
  | .tk1 _ => S.W
  | .tk2 _ _ => S.W
  | .tk3 _ _ _ => S.W
  | .fin _ _ _ => S.W × S.W

/-- The key schedule interface, EasyCrypt's `KS`. -/
@[reducible] def ksSpec : OracleSpec (KSQ S) := KSQ.Answer S

/-- The state every schedule draws on, EasyCrypt's `KV` without the ML-KEM
secret. -/
structure KV where
  /-- Whether `fin` has given the transport keys. -/
  fdone : Bool
  /-- temp_k1 values that are independent uniform values. -/
  t1 : S.DH → Option S.W
  /-- temp_k2 values that are independent uniform values. -/
  t2 : S.DH × S.SS → Option S.W
  /-- temp_k3 values that are independent uniform values. -/
  t3 : S.DH × S.SS × S.SS → Option S.W

/-- The initial state: `fin` not yet called and every table empty. -/
def KV.init : KV S := ⟨false, fun _ => none, fun _ => none, fun _ => none⟩

/-- A fresh uniform pair, sampled as two halves. -/
def fresh : ProbComp (S.W × S.W) := Mode.pick S .rand default

variable {S}
variable {m : Type → Type} [Monad m] [MonadLiftT ProbComp m]

/-- The real schedule from the ML-KEM secret `k`, EasyCrypt's `KSa`. -/
def ksa (k : S.W) : QueryImpl (ksSpec S) (StateT (KV S) m) where
  toFun
    | .tk1 z => pure (S.hkdf S.ck0 (some (k, z))).2
    | .tk2 z x2 => pure (S.hkdf (S.hkdf S.ck0 (some (k, z))).1 (some x2)).2
    | .tk3 z x2 x3 =>
      pure (S.hkdf (S.hkdf (S.hkdf S.ck0 (some (k, z))).1 (some x2)).1 (some x3)).2
    | .fin z x2 x3 => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        return S.hkdf (S.hkdf (S.hkdf (S.hkdf S.ck0 (some (k, z))).1 (some x2)).1
          (some x3)).1 none

/-- The answer of `fin`, followed by the mode's pick. -/
def withPick {σ : Type} (M : Mode) (sched : QueryImpl (ksSpec S) (StateT σ m)) :
    QueryImpl (ksSpec S) (StateT σ m) where
  toFun
    | .fin z x2 x3 => do
      let ks ← sched (.fin z x2 x3)
      liftM (M.pick S ks)
    | q => sched q

/-! ## Stored uniform handshake keys -/

/-- temp_k1 for `z`, sampled and stored on first use after the action `pre`,
which a reduction uses for its throwaway query. -/
def get1 (pre : S.DH → m Unit) (z : S.DH) : StateT (KV S) m S.W := do
  match (← get).t1 z with
  | some t => pure t
  | none => do
    liftM (pre z)
    let t ← liftM ($ᵗ S.W : ProbComp S.W)
    modify fun st => { st with t1 := Function.update st.t1 z (some t) }
    return t

/-- temp_k2 for `(z, x2)`, as `get1`. -/
def get2 (pre : S.DH → S.SS → m Unit) (z : S.DH) (x2 : S.SS) :
    StateT (KV S) m S.W := do
  match (← get).t2 (z, x2) with
  | some t => pure t
  | none => do
    liftM (pre z x2)
    let t ← liftM ($ᵗ S.W : ProbComp S.W)
    modify fun st => { st with t2 := Function.update st.t2 (z, x2) (some t) }
    return t

/-- temp_k3 for `(z, x2, x3)`, as `get1`. -/
def get3 (pre : S.DH → S.SS → S.SS → m Unit) (z : S.DH) (x2 x3 : S.SS) :
    StateT (KV S) m S.W := do
  match (← get).t3 (z, x2, x3) with
  | some t => pure t
  | none => do
    liftM (pre z x2 x3)
    let t ← liftM ($ᵗ S.W : ProbComp S.W)
    modify fun st => { st with t3 := Function.update st.t3 (z, x2, x3) (some t) }
    return t

/-- What the ideal schedule's `fin` does before it draws the fresh pair: on
the first call it sets the flag and fixes the three handshake keys. -/
def ks4Prep (z : S.DH) (x2 x3 : S.SS) : StateT (KV S) m Unit := do
  let st ← get
  if !st.fdone then do
    set { st with fdone := true }
    let _ ← get1 (fun _ => pure ()) z
    let _ ← get2 (fun _ _ => pure ()) z x2
    let _ ← get3 (fun _ _ _ => pure ()) z x2 x3

/-- The ideal schedule, EasyCrypt's `KS4`. Every handshake key is an
independent uniform value fixed on first use, and the transport keys are a
fresh uniform pair. -/
def ks4 : QueryImpl (ksSpec S) (StateT (KV S) m) where
  toFun
    | .tk1 z => get1 (fun _ => pure ()) z
    | .tk2 z x2 => do
      let _ ← get1 (fun _ => pure ()) z
      get2 (fun _ _ => pure ()) z x2
    | .tk3 z x2 x3 => do
      let _ ← get1 (fun _ => pure ()) z
      let _ ← get2 (fun _ _ => pure ()) z x2
      get3 (fun _ _ _ => pure ()) z x2 x3
    | .fin z x2 x3 => do
      ks4Prep z x2 x3
      liftM (fresh S)

/-! ## The schedules of the reductions -/

section Reductions

variable (S)

/-- A query to the first assumption's oracle. -/
def ikmQ (z : S.DH) : OracleComp (ikmSpec S) (S.W × S.W) :=
  query (spec := ikmSpec S) (Sum.inr z)

/-- A query to the multi-key oracle. -/
def muQ (i : Idx S) (x : Option S.SS) : OracleComp (muSpec S) (S.W × S.W) :=
  query (spec := muSpec S) (Sum.inr (i, x))

variable {S}

/-- Level zero, EasyCrypt's `KSx`: the first key derivation is asked of the
`IkmGame` oracle at the Diffie-Hellman value. -/
def ksx : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (ikmSpec S))) where
  toFun
    | .tk1 z => do
      let v ← liftM (ikmQ S z)
      return v.2
    | .tk2 z x2 => do
      let v ← liftM (ikmQ S z)
      return (S.hkdf v.1 (some x2)).2
    | .tk3 z x2 x3 => do
      let v ← liftM (ikmQ S z)
      return (S.hkdf (S.hkdf v.1 (some x2)).1 (some x3)).2
    | .fin z x2 x3 => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let v ← liftM (ikmQ S z)
        return S.hkdf (S.hkdf (S.hkdf v.1 (some x2)).1 (some x3)).1 none

/-- The throwaway queries of levels one to three. Each makes the multi-key
oracle sample a new key, at an input the schedule never asks under it. -/
def pre1 (z : S.DH) : OracleComp (muSpec S) Unit := do
  let _ ← muQ S (z, []) none

/-- See `pre1`. -/
def pre2 (z : S.DH) (x2 : S.SS) : OracleComp (muSpec S) Unit := do
  let _ ← muQ S (z, [x2]) none

/-- See `pre1`. -/
def pre3 (z : S.DH) (x2 x3 : S.SS) : OracleComp (muSpec S) Unit := do
  let _ ← muQ S (z, [x2, x3]) (some default)

/-- Level one, EasyCrypt's `KSb`: temp_k1 is stored uniform, and HKDF under
the chaining key after act one is asked of the multi-key oracle at index
`(z, [])`. -/
def ksb : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (muSpec S))) where
  toFun
    | .tk1 z => get1 pre1 z
    | .tk2 z x2 => do
      let _ ← get1 pre1 z
      let v ← liftM (muQ S (z, []) (some x2))
      return v.2
    | .tk3 z x2 x3 => do
      let _ ← get1 pre1 z
      let v ← liftM (muQ S (z, []) (some x2))
      return (S.hkdf v.1 (some x3)).2
    | .fin z x2 x3 => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let _ ← get1 pre1 z
        let v ← liftM (muQ S (z, []) (some x2))
        return S.hkdf (S.hkdf v.1 (some x3)).1 none

/-- Level two, EasyCrypt's `KSc`: temp_k2 is stored uniform too, and HKDF
under the chaining key after act two is asked at index `(z, [x2])`. -/
def ksc : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (muSpec S))) where
  toFun
    | .tk1 z => get1 (fun _ => pure ()) z
    | .tk2 z x2 => do
      let _ ← get1 (fun _ => pure ()) z
      get2 pre2 z x2
    | .tk3 z x2 x3 => do
      let _ ← get1 (fun _ => pure ()) z
      let _ ← get2 pre2 z x2
      let v ← liftM (muQ S (z, [x2]) (some x3))
      return v.2
    | .fin z x2 x3 => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let _ ← get1 (fun _ => pure ()) z
        let _ ← get2 pre2 z x2
        let v ← liftM (muQ S (z, [x2]) (some x3))
        return S.hkdf v.1 none

/-- Level three, EasyCrypt's `KSd`: temp_k3 is stored uniform as well, and
the final split is asked at index `(z, [x2, x3])`. -/
def ksd : QueryImpl (ksSpec S) (StateT (KV S) (OracleComp (muSpec S))) where
  toFun
    | .tk1 z => get1 (fun _ => pure ()) z
    | .tk2 z x2 => do
      let _ ← get1 (fun _ => pure ()) z
      get2 (fun _ _ => pure ()) z x2
    | .tk3 z x2 x3 => do
      let _ ← get1 (fun _ => pure ()) z
      let _ ← get2 (fun _ _ => pure ()) z x2
      get3 pre3 z x2 x3
    | .fin z x2 x3 => do
      let st ← get
      if st.fdone then liftM (fresh S) else do
        set { st with fdone := true }
        let _ ← get1 (fun _ => pure ()) z
        let _ ← get2 (fun _ _ => pure ()) z x2
        let _ ← get3 pre3 z x2 x3
        liftM (muQ S (z, [x2, x3]) none)

end Reductions

end PqNoise.VCV
