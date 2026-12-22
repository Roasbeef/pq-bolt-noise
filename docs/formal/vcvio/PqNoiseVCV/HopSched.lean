import PqNoiseVCV.HopA

/-!
# The IND-CCA game with a random key is the real schedule game

EasyCrypt's `hop_sched`. In the IND-CCA game with the bit set to `true`, the
reduction `redB` receives a uniform key in place of the act three ML-KEM
secret and runs the handshake with the real key schedule keyed by it. That
is `KSG(Init0, KSa, DP)`, except that the key is drawn before the
responder's ML-KEM key pair and the act three encapsulation rather than after.
The proof composes the reduction with the game's decapsulation oracle into
one handler, checks it query by query against `dp`'s handler composed with
the real schedule, and swaps the independent draws.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-- `unifVia` into a stateful `ProbComp` handler is VCVio's forwarding
handler, lifted. -/
theorem unifVia_eq (σ : Type) :
    unifVia (StateT σ ProbComp) = (QueryImpl.id' unifSpec).liftTarget (StateT σ ProbComp) := rfl

/-- A schedule handler answers a lifted `ProbComp` with the same draw,
leaving the schedule state alone. -/
@[simp] theorem ksImpl_lift (M : Mode) (sched : QueryImpl (ksSpec S) (StateT (KV S) ProbComp))
    {α : Type} (p : ProbComp α) :
    simulateQ (ksImpl S M sched) (monadLift p : OracleComp (unifSpec + ksSpec S) α) =
      (liftM p : StateT (KV S) ProbComp α) := by
  change simulateQ _ (liftM p : OracleComp (unifSpec + ksSpec S) α) = _
  rw [← liftComp_eq_liftM, ksImpl, QueryImpl.simulateQ_add_liftComp_left, unifVia_eq,
    simulateQ_liftTarget, simulateQ_id']

/-- `simulateQ_passthrough_lift` in the form `simp` leaves it in. -/
@[simp] theorem sim_id_lift {ι : Type} {X : OracleSpec ι} (so : QueryImpl X ProbComp)
    {α : Type} (p : ProbComp α) :
    simulateQ (QueryImpl.id' unifSpec + so) (monadLift p : OracleComp (unifSpec + X) α) = p := by
  have := simulateQ_passthrough_lift so p
  simpa using this

/-- The handler of `redB`, answered by the IND-CCA game's oracle, is the real
schedule composed with `dp`'s decapsulation, query by query. -/
theorem compose_B (M : Mode) (k : S.W) (sk : S.MSK) (c : S.MCT) :
    (unifSpec.passthrough + decImpl S sk c).mapStateTBase (redBImpl S M k) =
      ksImpl S M (ksa k) ∘ₛ dpImpl S sk c := by
  refine QueryImpl.ext fun q => StateT.ext fun s => ?_
  rcases q with (n | q) | c'
  · simp [QueryImpl.mapStateTBase, redBImpl, dpImpl, unifVia]
  · rcases s with ⟨fd, t3, t4⟩
    cases q <;> cases fd <;> simp [QueryImpl.mapStateTBase, redBImpl, dpImpl, ksImpl, withPick, ksa, ksPass]
  · simp [QueryImpl.mapStateTBase, redBImpl, dpImpl, decImpl, QueryImpl.simulateQ_add_liftM_query_right]

/-- The handshake after the responder's key pair, with a real schedule keyed by
`k` and decapsulation under `sk` refusing `c`. -/
noncomputable def schedRun (M : Mode) (A : Adversary S) (k : S.W) (kp : S.MPK × S.MSK)
    (e : S.W × S.MCT) : ProbComp Bool :=
  (simulateQ (ksImpl S M (ksa k) ∘ₛ dpImpl S kp.2 e.2) (body S A kp.1 e.2)).run' (KV.init S)

/-- The random-key IND-CCA game against `redB`, unfolded. -/
theorem cca_eq (M : Mode) (A : Adversary S) :
    indCCA S true (redB S M A) =
      (S.kg >>= fun kp => S.enc kp.1 >>= fun e => $ᵗ S.W >>= fun k => schedRun S M A k kp e) := by
  simp only [indCCA, ite_true, redB, schedRun, StateT.run'_eq, simulateQ_map,
    QueryImpl.simulateQ_mapStateTBase_run, compose_B]

/-- The real schedule game against `dp`, unfolded. -/
theorem ksg_eq (M : Mode) (A : Adversary S) :
    ksgReal S M (dp S A) =
      ($ᵗ S.W >>= fun k => S.kg >>= fun kp => S.enc kp.1 >>= fun e => schedRun S M A k kp e) := by
  simp only [ksgReal, ksg, runKS, dp, schedRun, simulateQ_bind, StateT.run'_eq, ksImpl_lift,
    QueryImpl.simulateQ_compose, StateT.run_bind, OracleComp.liftM_run_StateT, bind_assoc,
    pure_bind, map_bind]

/-- EasyCrypt's `hop_sched`: with a uniform key in place of the act three ML-KEM
secret, the reduction `redB` is the handshake over the real key schedule.
The two games make the same draws in a different order. -/
theorem hop_sched (M : Mode) (A : Adversary S) :
    indCCA S true (redB S M A) =ᵈ ksgReal S M (dp S A) := by
  rw [cca_eq, ksg_eq]
  refine (EvalDistEq.bind_right S.kg fun (kp : S.MPK × S.MSK) =>
    OracleComp.EvalDistEq.bind_bind_swap (S.enc kp.1) ($ᵗ S.W) _).trans ?_
  exact OracleComp.EvalDistEq.bind_bind_swap S.kg ($ᵗ S.W) _

end PqNoise.VCV
