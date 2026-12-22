import PqNoiseVCV.Final
import PqNoiseVCV.HopSched
import PqNoiseVCV.KX1

/-!
# The target statement, and what it rests on here

`InitiatorKeySecrecy` restates EasyCrypt's `initiator_key_secrecy`
(`docs/formal/easycrypt/Secrecy.ec`): under perfect correctness of the
ML-KEM half, the advantage of any adversary in telling the initiator's
transport keys from a fresh uniform pair in `kx` is at most the sum of ten
terms, five for each mode: the probability that `redR` finds a second
preimage of an honest key's transport id, the IND-CCA advantage of the
ML-KEM half against `redB`, the `DualGame` advantage against `redA`, and
the `MuGame` advantages against `redB1` and `redC`. Advantages are
`ENNReal.absDiff` of the probabilities of output `true`, VCVio's
convention, where EasyCrypt uses the absolute difference of reals.

Of the game steps EasyCrypt chains together, `hop_sched`, `hopA` and
`hop_final` are proved in this workspace. The other five are stated below
as named propositions and are not proved here: `HopId` (EasyCrypt's
`id_close` and `bad_spr`, the step to `KX1`), `HopKem` (EasyCrypt's
`lazy_eager` and `kem_close`, under perfect correctness) and `HopB` to
`HopD` (the lazy sampling steps of `Schedule.ec`).
`initiator_key_secrecy_of_hops` proves the target from those five, so the
target holds in this workspace exactly to the extent that they do; no
theorem here assumes them in any other way.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec ENNReal

variable (S : Suite)

/-- The probability that a game outputs `true`. -/
noncomputable def pr (g : ProbComp Bool) : ℝ≥0∞ := Pr{let b ← g}[b = true]

/-- The advantage between two games. -/
noncomputable def gap (g h : ProbComp Bool) : ℝ≥0∞ := ENNReal.absDiff (pr g) (pr h)

/-- The ML-KEM half is perfectly correct, EasyCrypt's `dec_correct`: an
honestly made ciphertext decapsulates to its secret under an honestly made
key. -/
def PerfectlyCorrect : Prop :=
  ∀ pk sk s c, (pk, sk) ∈ support S.kg → (s, c) ∈ support (S.enc pk) → S.dec sk c = some s

/-- The five advantage terms of one mode. -/
noncomputable def modeBound (M : Mode) (A : Adversary S) : ℝ≥0∞ :=
  pr (spr S (redR S M A)) +
  gap (indCCA S false (redB S M A)) (indCCA S true (redB S M A)) +
  gap (dualReal S (redA S M (dp S A))) (dualIdeal S (redA S M (dp S A))) +
  gap (muReal S (redB1 S M (dp S A))) (muIdeal S (redB1 S M (dp S A))) +
  gap (muReal S (redC S M (dp S A))) (muIdeal S (redC S M (dp S A)))

/-- EasyCrypt's `initiator_key_secrecy`, restated. -/
def InitiatorKeySecrecy : Prop :=
  PerfectlyCorrect S → ∀ A : Adversary S,
    gap (kx S .real A) (kx S .rand A) ≤ modeBound S .real A + modeBound S .rand A

/-- EasyCrypt's `id_close` followed by `bad_spr`: `KX` and `KX1` differ by at
most the probability that `R` finds a second preimage. Not proved here. -/
def HopId : Prop :=
  ∀ (M : Mode) (A : Adversary S), gap (kx S M A) (kx1 S M A) ≤ pr (spr S (redR S M A))

/-- EasyCrypt's `lazy_eager` followed by `kem_close`, with the correctness
term zero: under perfect correctness, `KX1` and the IND-CCA game with the
real key against `redB` output `true` equally often. Not proved here. -/
def HopKem : Prop :=
  PerfectlyCorrect S → ∀ (M : Mode) (A : Adversary S),
    pr (kx1 S M A) = pr (indCCA S false (redB S M A))

/-- EasyCrypt's `hopB`. Not proved here. -/
def HopB : Prop :=
  ∀ (M : Mode) (D : KSDist S), pr (dualIdeal S (redA S M D)) = pr (muReal S (redB1 S M D))

/-- EasyCrypt's `hopC`. Not proved here. -/
def HopC : Prop :=
  ∀ (M : Mode) (D : KSDist S), pr (muIdeal S (redB1 S M D)) = pr (muReal S (redC S M D))

/-- EasyCrypt's `hopD`. Not proved here. -/
def HopD : Prop :=
  ∀ (M : Mode) (D : KSDist S), pr (muIdeal S (redC S M D)) = pr (ksgIdeal S M D)

/-- The triangle inequality along five steps. -/
theorem chain5 (x0 x1 x2 x3 x4 x5 : ℝ≥0∞) :
    ENNReal.absDiff x0 x5 ≤ ENNReal.absDiff x0 x1 + ENNReal.absDiff x1 x2 +
      ENNReal.absDiff x2 x3 + ENNReal.absDiff x3 x4 + ENNReal.absDiff x4 x5 := by
  calc ENNReal.absDiff x0 x5
      ≤ ENNReal.absDiff x0 x4 + ENNReal.absDiff x4 x5 := absDiff_triangle _ _ _
    _ ≤ (ENNReal.absDiff x0 x3 + ENNReal.absDiff x3 x4) + ENNReal.absDiff x4 x5 := by
        gcongr; exact absDiff_triangle _ _ _
    _ ≤ ((ENNReal.absDiff x0 x2 + ENNReal.absDiff x2 x3) + ENNReal.absDiff x3 x4) +
          ENNReal.absDiff x4 x5 := by
        gcongr; exact absDiff_triangle _ _ _
    _ ≤ (((ENNReal.absDiff x0 x1 + ENNReal.absDiff x1 x2) + ENNReal.absDiff x2 x3) +
          ENNReal.absDiff x3 x4) + ENNReal.absDiff x4 x5 := by
        gcongr; exact absDiff_triangle _ _ _

/-- One mode: the game is within that mode's five terms of the ideal schedule
game. -/
theorem kx_le_ideal (hi : HopId S) (hk : HopKem S) (hB : HopB S) (hC : HopC S) (hD : HopD S)
    (hc : PerfectlyCorrect S) (M : Mode) (A : Adversary S) :
    ENNReal.absDiff (pr (kx S M A)) (pr (ksgIdeal S M (dp S A))) ≤ modeBound S M A := by
  have h1 : pr (indCCA S true (redB S M A)) = pr (dualReal S (redA S M (dp S A))) := by
    rw [← hopA]
    exact (hop_sched S M A).prEvent_eq _
  have h0 := hi M A
  unfold gap at h0
  rw [hk hc M A] at h0
  rw [← hD M (dp S A)]
  unfold modeBound gap
  rw [← h1, ← hB, ← hC]
  refine (chain5 (pr (kx S M A)) (pr (indCCA S false (redB S M A)))
    (pr (indCCA S true (redB S M A))) (pr (dualIdeal S (redA S M (dp S A))))
    (pr (muIdeal S (redB1 S M (dp S A)))) (pr (muIdeal S (redC S M (dp S A))))).trans ?_
  exact add_le_add (add_le_add (add_le_add (add_le_add h0 le_rfl) le_rfl) le_rfl) le_rfl

/-- The target, from the five steps not proved here. `hop_sched`, `hopA` and
`hop_final` are used as proved theorems. -/
theorem initiator_key_secrecy_of_hops (hi : HopId S) (hk : HopKem S) (hB : HopB S)
    (hC : HopC S) (hD : HopD S) : InitiatorKeySecrecy S := by
  intro hc A
  have hr := kx_le_ideal S hi hk hB hC hD hc .real A
  have hd := kx_le_ideal S hi hk hB hC hD hc .rand A
  rw [show pr (ksgIdeal S .real (dp S A)) = pr (ksgIdeal S .rand (dp S A)) from
    hop_final_pr S (dp S A)] at hr
  unfold gap
  refine (absDiff_triangle _ (pr (ksgIdeal S .rand (dp S A))) _).trans ?_
  rw [absDiff_comm (pr (ksgIdeal S .rand (dp S A)))]
  exact add_le_add hr hd

end PqNoise.VCV
