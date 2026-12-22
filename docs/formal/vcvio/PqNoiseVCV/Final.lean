import PqNoiseVCV.Reduction

/-!
# The last step: the ideal schedule does not depend on the mode

EasyCrypt's `hop_final`. In the ideal schedule the transport keys are a fresh
uniform pair, so handing the adversary another fresh pair instead changes
nothing. Because `withPick` puts the mode into the schedule's answer to
`fin`, the statement holds for every program over the key schedule, not only
for the handshake: it is a fact about the two handlers, query by query.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- A fresh pair followed by either pick is a fresh pair. -/
theorem fresh_pick (M : Mode) : (fresh S >>= M.pick S) =ᵈ fresh S := by
  cases M with
  | real =>
    show (fresh S >>= fun k => pure k) =ᵈ fresh S
    rw [bind_pure]
  | rand => exact EvalDistEq.bind_const (fresh S) (fresh S)

/-- The handler of the ideal schedule, with uniform sampling and a mode. -/
abbrev idealImpl (M : Mode) : QueryImpl (unifSpec + ksSpec S) (StateT (KV S) ProbComp) :=
  ksImpl S M ks4

/-- Query by query, the ideal schedule answers the same in either mode. -/
theorem idealImpl_query (M : Mode) (q : (unifSpec + ksSpec S).Domain) (s : KV S) :
    ((idealImpl S M) q).run s =ᵈ ((idealImpl S .real) q).run s := by
  rcases q with n | q
  · exact EvalDistEq.refl _
  · cases q with
    | tk1 z => exact EvalDistEq.refl _
    | tk2 z x2 => exact EvalDistEq.refl _
    | tk3 z x2 x3 => exact EvalDistEq.refl _
    | fin z x2 x3 =>
      simp only [idealImpl, ksImpl, QueryImpl.add_apply_inr]
      change ((do let ks ← (do ks4Prep z x2 x3; liftM (fresh S)); liftM (M.pick S ks)) :
        StateT (KV S) ProbComp _).run s =ᵈ ((do let ks ← (do ks4Prep z x2 x3; liftM (fresh S)); liftM (Mode.real.pick S ks)) : StateT (KV S) ProbComp _).run s
      simp only [bind_assoc, StateT.run_bind]
      refine EvalDistEq.bind_right _ fun p => ?_
      have key : ∀ M' : Mode,
          (do
            let q ← (liftM (fresh S) : StateT (KV S) ProbComp _).run p.2
            (liftM (M'.pick S q.1) : StateT (KV S) ProbComp _).run q.2) =
            (fun b => (b, p.2)) <$> (fresh S >>= M'.pick S) := by
        intro M'
        simp [liftM, monadLift, MonadLift.monadLift, map_bind]
      rw [key, key]
      exact ((fresh_pick S M).trans (fresh_pick S .real).symm).map _

/-- EasyCrypt's `hop_final`, for every program over the key schedule: under
the ideal schedule the real transport keys and a fresh uniform pair give the
same distribution. -/
theorem hop_final (D : KSDist S) : ksgIdeal S .real D =ᵈ ksgIdeal S .rand D := by
  have h := OracleComp.evalDistEq_simulateQ_run (idealImpl S .rand) (idealImpl S .real)
    (fun q s => idealImpl_query S .rand q s) D (KV.init S)
  simp only [ksgIdeal, ksg, pure_bind, runKS, StateT.run'_eq]
  exact (h.map Prod.fst).symm

/-- `hop_final` as an equality of the probabilities that the game outputs
`true`. -/
theorem hop_final_pr (D : KSDist S) :
    Pr{let b ← ksgIdeal S .real D}[b = true] = Pr{let b ← ksgIdeal S .rand D}[b = true] :=
  (hop_final S D).prEvent_eq _

end PqNoise.VCV
