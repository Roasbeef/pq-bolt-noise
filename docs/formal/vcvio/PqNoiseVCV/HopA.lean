import PqNoiseVCV.Reduction

/-!
# The first schedule step: the real schedule is `DualGame` against `CA`

EasyCrypt's `hopA`: for every program over the key schedule, the real
schedule from a uniform ML-KEM secret is the reduction `redA` (EasyCrypt's
`CA`) run against the real `DualGame` oracle, whose key is that secret. The
proof composes the two simulations into one handler with VCVio's
`QueryImpl.simulateQ_mapStateTBase_run` and checks that handler against the
real schedule query by query. The two games are equal as computations, not
only in distribution.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- A `ProbComp` lifted into a computation that may also make other queries
is simulated back to itself by a handler that passes uniform sampling
through. -/
theorem simulateQ_passthrough_lift {ι : Type} {X : OracleSpec ι} (so : QueryImpl X ProbComp)
    {α : Type} (p : ProbComp α) :
    simulateQ (unifSpec.passthrough + so) (monadLift p : OracleComp (unifSpec + X) α) = p := by
  change simulateQ _ (liftM p : OracleComp (unifSpec + X) α) = p
  rw [← liftComp_eq_liftM, QueryImpl.passthrough_add, QueryImpl.simulateQ_add_liftComp_left]
  simp

/-- Running a `ProbComp` lifted into `StateT` over a larger oracle
computation leaves the state alone. -/
@[simp] theorem run_liftM_prob {ι : Type} {X : OracleSpec ι} {σ α : Type} (p : ProbComp α)
    (st : σ) :
    (liftM p : StateT σ (OracleComp (unifSpec + X)) α).run st =
      (monadLift p : OracleComp (unifSpec + X) α) >>= fun a => pure (a, st) := by
  change liftComp ((liftM p : StateT σ ProbComp α).run st) (unifSpec + X) = _
  rw [OracleComp.liftM_run_StateT, liftComp_bind]
  simp only [liftComp_pure]
  rfl

/-- The real `DualGame` oracle answers a lifted `ProbComp` with itself. -/
@[simp] theorem dual_lift (k : S.W) {α : Type} (p : ProbComp α) :
    simulateQ ((dualPRF S).prfRealQueryImpl k) (monadLift p : OracleComp (dualSpec S) α) = p :=
  simulateQ_passthrough_lift _ p

/-- The real `DualGame` oracle answers a query with HKDF at the queried salt,
keyed by its key and the queried Diffie-Hellman value. -/
@[simp] theorem dual_query (k s : S.W) (z : S.DH) :
    simulateQ ((dualPRF S).prfRealQueryImpl k) (dualQ S s z) = pure (S.hkdf s (some (k, z))) := by
  simp [dualQ, PRFScheme.prfRealQueryImpl, dualPRF]

/-- The reduction's schedule, answered by the real `DualGame` oracle keyed by
`k`, is the real schedule keyed by `k`, query by query. -/
theorem ksx_real (M : Mode) (k : S.W) :
    ((dualPRF S).prfRealQueryImpl k).mapStateTBase (ksImpl S M ksx) = ksImpl S M (ksa k) := by
  refine QueryImpl.ext fun q => StateT.ext fun st => ?_
  rcases q with n | q
  · simp [QueryImpl.mapStateTBase, ksImpl, unifVia]
  · rcases st with ⟨fd, t3, t4⟩
    cases q <;> cases fd <;> simp [QueryImpl.mapStateTBase, ksImpl, withPick, ksx, ksa]

/-- EasyCrypt's `hopA`, for every program over the key schedule and either
mode: `KSG(Init0, KSa, D) = DualGame(DualReal, CA(D))`. -/
theorem hopA (M : Mode) (D : KSDist S) : ksgReal S M D = dualReal S (redA S M D) := by
  simp only [ksgReal, ksg, dualReal, PRFScheme.prfRealExperiment, redA, runKS, StateT.run'_eq,
    simulateQ_map, QueryImpl.simulateQ_mapStateTBase_run, ksx_real]
  rfl

end PqNoise.VCV
