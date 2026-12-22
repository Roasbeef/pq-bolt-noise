import PkgInit
import Perennial.Proof.encoding.binary.Results

/-!
`cipherState.nonceBytes`: BOLT 8's nonce encoding, four zero bytes and the
counter as a 64-bit little-endian integer. `NonceModel.lean` ties the result
to the Lean harness's encoding.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode
open github_com.roasbeef.pq_bolt_noise

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

/-- `nonceBytes` returns four zero bytes followed by `u64Le` of the counter
and leaves the cipher state as it was. -/
theorem wp_nonceBytes (l : Loc) (c : cipherState) (dq : DFrac) :
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ l ↦{dq} c }}
      (App (Val (l @!! go.GoType.PointerType cipherState.ty @!! go!"nonceBytes")) (Val #()))
    {{ RET #(array.mk 12 (List.replicate 4 (W8 0) ++ u64Le c.nonce')); l ↦{dq} c }} := by
  wp_start as Hc
  ihave %hl := typedPointsto_not_null _ _ _ $$ Hc
  iStructNamed Hc
  wp_auto
  ihave bs := slice_array n_ptr 12 (zero_val (GoArray w8 12)) (by decide) $$ n
  rw [show (zero_val (GoArray w8 12)).arr = List.replicate 12 (zero_val w8) by rfl]
  icases (ownSlice_split_all (W64 4) (slice.mk n_ptr (W64 12) (W64 12)) (DFrac.own 1)
    (List.replicate 12 (zero_val w8))
    (by exact (by decide : 0 ≤ sint.Z (W64 4) ∧ sint.Z (W64 4) ≤ sint.Z (W64 12)))).1 $$ bs with ⟨front, back⟩
  rw [show List.take (sint.nat (W64 4)) (List.replicate 12 (zero_val w8)) =
      List.replicate 4 (zero_val w8) by rfl,
    show List.drop (sint.nat (W64 4)) (List.replicate 12 (zero_val w8)) =
      List.replicate 8 (zero_val w8) ++ [] by rfl]
  ihave #Hbin : isPkgInit (PROP := IProp GF) pkg_id.encoding.binary $$ []
  · iPkgInit
  let dest := slice.slice (slice.mk n_ptr (W64 12) (W64 12)) w8 (W64 4) (W64 12)
  rw [show slice.mk (arrayIndexRef w8 (sint.Z (W64 4)) n_ptr) (W64 12 - W64 4) (W64 12 - W64 4)
      = dest by rfl]
  wp_apply encoding.binary.wp_LittleEndian_PutUint64 dest (List.replicate 8 (zero_val w8)) []
    c.nonce' rfl $$ [back] as back
  · iexact back
  ihave buf : (slice.mk n_ptr (W64 12) (W64 12) ↦*
      (List.replicate 4 (zero_val w8) ++ u64Le c.nonce')) $$ [front back]
  · iapply (ownSlice_split_all (W64 4) (slice.mk n_ptr (W64 12) (W64 12)) (DFrac.own 1)
      (List.replicate 4 (zero_val w8) ++ u64Le c.nonce')
      (by exact (by decide : 0 ≤ sint.Z (W64 4) ∧ sint.Z (W64 4) ≤ sint.Z (W64 12)))).2
    rw [show sint.nat (W64 4) = (List.replicate 4 (zero_val w8)).length by rfl,
      List.take_left, List.drop_left]
    rw [List.append_nil]
    iframe
  rw [ownSlice_unseal]
  iunfold ownSliceDef at buf
  icases buf with (h | ⟨out, _⟩)
  · icases h with %h
    have e := congrArg (fun s : GoSlice => s.len) h.1
    exact False.elim ((by decide : W64 12 ≠ W64 0) e)
  wp_auto
  simp only [show sint.Z (W64 12) = (12 : Int) by decide,
    show zero_val w8 = W8 0 by rfl]
  iapply HΦ
  iapply typedPointsto_combine _ _ _ hl
  simp only [TypedPointsto.typedPointstoDef]
  iframe

end
end Perennial
