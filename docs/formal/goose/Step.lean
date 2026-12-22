import CheckAct

/-!
The step machine of `Machine`: `finish`, which records the outcome of an
act, and `expect`, which every act method calls before doing anything. The
Lean model has no counterpart; it puts the call order in the types of the
act functions instead, so these specifications are stated against the Go
`step` values directly.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode
open github_com.roasbeef.pq_bolt_noise

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

/-- `finish(err, next)` sets the step to `next` when `err` is nil and to
`stepFailed` (5) otherwise, and changes no other field. -/
theorem wp_finish (l : Loc) (m : Machine) (err : GoInterface) (next : w8) :
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ l ↦ m }}
      (App (App (Val (l @!! go.GoType.PointerType Machine.ty @!! go!"finish")) (Val #err)) (Val #next))
    {{ RET #(); l ↦ { m with step' := if err = interface.nil then next else W8 5 } }} := by
  wp_start as Hm
  cases err with
  | nil =>
    wp_auto
    simp only [↓reduceIte]
    iapply HΦ
    iexact Hm
  | ok i =>
    simp only [stepFailed]
    wp_auto
    simp only [reduceCtorEq, ↓reduceIte]
    iapply HΦ
    iexact Hm

set_option hygiene false in
/-- The failure path of `expect` once `role` is set: read both step names,
build the argument slice, call `fmt.Errorf`, and give back the machine. It
stops at the pure part of the postcondition. Hypothesis names are shared
with `wp_expect`, so the macro is not hygienic. -/
macro "expect_fail" a:term "," b:term : tactic => `(tactic| (
  try rw [hz]
  try rw [hzs]
  rw [ite_eq_left (by constructor <;> simp only [uint.nat, uint.Z] at * <;> omega)]
  ihave #E1 := stepName_at $a (by simp only [uint.nat, uint.Z] at *; omega) $$ HNames
  wp_auto
  try rw [hz]
  try rw [hzs]
  rw [ite_eq_left (by constructor <;> simp only [uint.nat, uint.Z] at * <;> omega)]
  ihave #E2 := stepName_at $b (by simp only [uint.nat, uint.Z] at *; omega) $$ HNames
  wp_auto
  wp_apply wp_slice_literal (V := GoInterface) (t := go.any) _
  isplitr
  · ipureintro; rfl
  iintro %sl ⟨Hsl, -⟩
  simp only [show sint.nat (W64 (0 + 1)) = 1 by rfl, show sint.nat (W64 (0 + 1 + 1)) = 2 by rfl,
    show sint.nat (W64 (0 + 1 + 1 + 1)) = 3 by rfl, List.set_cons_succ, List.set_cons_zero]
  wp_apply fmt.wp_Errorf _ _ _ (DFrac.own 1) $$ [Hsl] as %err ⟨Hsl, -⟩
  · iframe
    iapply expect_args _ est _ _ _ _ (by decide)
    iexact HStE
  rw [← hb]
  ihave Hm : l ↦{dm} m $$ [-HΦ]
  · iapply typedPointsto_combine _ _ _ hl
    simp only [TypedPointsto.typedPointstoDef]
    iframe
  iapply HΦ
  iframe
  ipureintro))

omit package_sem in
/-- Entry `j` of the package variable `stepNames`, read through its persistent
points-to. -/
theorem stepName_at (j : Nat) (hj : j < 6) :
    (typedPointsto (globalAddr stepNames) (array.mk 6 stepNameList : GoArray GoString 6)
      DFrac.discard : IProp GF) ⊢
    typedPointsto (arrayIndexRef GoString (j : Int) (globalAddr stepNames))
      (stepNameList[j]'(by simp [stepNameList]; omega)) DFrac.discard := by
  iintro #H
  icases array_acc _ (j : Int) _ _ _ (stepNameList[j]'(by simp [stepNameList]; omega))
    (by omega) (by simp) $$ H with ⟨E, -⟩
  iexact E

/-- The arguments of the `fmt.Errorf` call in `expect`: an `errors.New` error
under `%w` and three strings under `%s`. -/
theorem expect_args (format : GoString) (x : Loc) (msg a b c : GoString)
    (hds : fmt.fmtDirectives format =
      some [⟨W8 119, false⟩, ⟨W8 115, false⟩, ⟨W8 115, false⟩, ⟨W8 115, false⟩]) :
    (□ ∀ Φ : val → IProp GF, ▷ Φ #msg -∗
      WP (App (Val #(methods (go.GoType.PointerType errors.errorString.ty) go!"Error" #x)) (Val #()))
        {{ Φ }}) ⊢
    fmt.argsOk fmt.errorfVerbs format
      [interface.mkOk (go.GoType.PointerType errors.errorString.ty) #x,
       interface.mkOk go.string #a, interface.mkOk go.string #b, interface.mkOk go.string #c] := by
  iintro #HE
  iapply (fmt.argsOk_intro hds)
  unfold fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt
  isplitr
  · unfold fmt.argOkAt
    iright
    iright
    ileft
    isplitr
    · ipureintro
      exact ⟨by decide, rfl, fun _ => fmt.errorString_facts.2⟩
    unfold fmt.argOk
    iright
    ileft
    isplitr
    · iapply errorString_method
      iexact HE
    · ipureintro
      exact fmt.errorString_facts
  isplitr
  · iapply fmt.argOkAt_of_argWf
    intro ii h
    exact fmt.ArgsWf.cons_string a [] fmt.ArgsWf.nil ii (by rw [← h]; simp)
  isplitr
  · iapply fmt.argOkAt_of_argWf
    intro ii h
    exact fmt.ArgsWf.cons_string b [] fmt.ArgsWf.nil ii (by rw [← h]; simp)
  isplitr
  · iapply fmt.argOkAt_of_argWf
    intro ii h
    exact fmt.ArgsWf.cons_string c [] fmt.ArgsWf.nil ii (by rw [← h]; simp)
  itrivial

/-- `expect(initiator, s)` returns nil exactly when the machine is at step
`s` and its role is `initiator`, and changes nothing. Both step values must
index `stepNames`, as every step the package defines does; the error path
formats them. -/
theorem wp_expect (l : Loc) (m : Machine) (dm : DFrac) (initiator : Bool) (s : w8)
    (hs : uint.Z s < 6) (hm : uint.Z m.step' < 6) :
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ noiseReady ∗
        l ↦{dm} m }}
      (App (App (Val (l @!! go.GoType.PointerType Machine.ty @!! go!"expect"))
        (Val #initiator)) (Val #s))
    {{ (err : GoInterface), RET #err; l ↦{dm} m ∗
        ⌜err = interface.nil ↔ (m.step' = s ∧ m.initiator' = initiator)⌝ }} := by
  wp_start as ⟨#Hready, Hm⟩
  ihave %hl := typedPointsto_not_null _ _ _ $$ Hm
  iStructNamed Hm
  iunfold noiseReady at Hready
  icases Hready with ⟨#HState, #HSize, #HVersion, #HNames⟩
  iunfold errors.newVar at HState
  icases HState with ⟨%est, #HStG, #HStS, #HStE⟩
  wp_auto
  have hz : sint.Z (W64 (uint.Z m.step')) = ((uint.nat m.step' : Nat) : Int) := by
    simp only [uint.nat, uint.Z, sint.Z] at hm ⊢
    word
  have hzs : sint.Z (W64 (uint.Z s)) = ((uint.nat s : Nat) : Int) := by
    simp only [uint.nat, uint.Z, sint.Z] at hs ⊢
    word
  wp_if_destruct
  · wp_if_destruct
    · ihave Hm : l ↦{dm} m $$ [-HΦ]
      · iapply typedPointsto_combine _ _ _ hl
        simp only [TypedPointsto.typedPointstoDef]
        iframe
      iapply HΦ
      iframe
      ipureintro
      simp
    · cases hb : m.initiator' <;> wp_auto
      · expect_fail (uint.nat m.step'), (uint.nat m.step')
        constructor <;> intro h <;> simp_all
      · expect_fail (uint.nat m.step'), (uint.nat m.step')
        constructor <;> intro h <;> simp_all
  · cases hb : m.initiator' <;> wp_auto
    · expect_fail (uint.nat m.step'), (uint.nat s)
      constructor <;> intro h <;> simp_all
    · expect_fail (uint.nat m.step'), (uint.nat s)
      constructor <;> intro h <;> simp_all

end
end Perennial
