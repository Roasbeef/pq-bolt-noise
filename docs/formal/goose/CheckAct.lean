import Ready
import Perennial.Proof.fmt.Link

/-!
`Machine.checkAct`, the length and version check every act reader runs
first, including both error paths, which call `fmt.Errorf` with an `%w` of
`ErrActSize` or `ErrVersion`. `fmt.Errorf` is Perennial's proved
specification, not an assumption.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode
open github_com.roasbeef.pq_bolt_noise

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

omit package_sem in
/-- `Error` of an error that `errors.New(msg)` made, in the form `fmt.Errorf`
asks of a `%w` argument. -/
theorem errorString_method (x : Loc) (msg : GoString) :
    (□ ∀ Φ : val → IProp GF, ▷ Φ #msg -∗
      WP (App (Val #(methods (go.GoType.PointerType errors.errorString.ty) go!"Error" #x)) (Val #()))
        {{ Φ }}) ⊢
    fmt.stringMethodSpec (interface.mk (go.GoType.PointerType errors.errorString.ty) #x) go!"Error" := by
  iintro #HE
  unfold fmt.stringMethodSpec
  imodintro
  iintro %Φ HΦ
  iapply HE
  inext
  iapply HΦ

/-- The arguments of the two `fmt.Errorf` calls in `checkAct`: a string under
`%s`, an `errors.New` error under `%w`, and two Go integers under `%d`. -/
theorem checkAct_args (format : GoString) (name : GoString) (x : Loc) (msg : GoString)
    (a b : GoInterfaceOk) (za zb : Int) (ha : fmt.IntArgValue a za) (hb : fmt.IntArgValue b zb)
    (hds : fmt.fmtDirectives format =
      some [⟨W8 115, false⟩, ⟨W8 119, false⟩, ⟨W8 100, false⟩, ⟨W8 100, false⟩]) :
    (□ ∀ Φ : val → IProp GF, ▷ Φ #msg -∗
      WP (App (Val #(methods (go.GoType.PointerType errors.errorString.ty) go!"Error" #x)) (Val #()))
        {{ Φ }}) ⊢
    fmt.argsOk fmt.errorfVerbs format
      [interface.mkOk go.string #name,
       interface.mkOk (go.GoType.PointerType errors.errorString.ty) #x,
       interface.ok a, interface.ok b] := by
  iintro #HE
  iapply (fmt.argsOk_intro hds)
  unfold fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt fmt.argsOkAt
  isplitr
  · iapply fmt.argOkAt_of_argWf
    intro ii h
    exact fmt.ArgsWf.cons_string name [] fmt.ArgsWf.nil ii (by rw [← h]; simp)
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
    exact fmt.ArgsWf.cons_int a za [] ha fmt.ArgsWf.nil ii (by rw [← h]; simp)
  isplitr
  · iapply fmt.argOkAt_of_argWf
    intro ii h
    exact fmt.ArgsWf.cons_int b zb [] hb fmt.ArgsWf.nil ii (by rw [← h]; simp)
  itrivial

/-- `checkAct(act, size, name)` returns nil exactly when the act is `size`
bytes long and its first byte is the version in `Params`, and changes
nothing. `size` must be positive, as every act size is: with a zero size an
empty act would pass the length check and Go would panic reading its first
byte. -/
theorem wp_checkAct (l : Loc) (m : Machine) (dm : DFrac) (p : Params) (dp : DFrac)
    (act : GoSlice) (bs : List w8) (da : DFrac) (size : w64) (name : GoString)
    (hsize : 0 < sint.Z size) :
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ noiseReady ∗
        l ↦{dm} m ∗ m.params' ↦{dp} p ∗ act ↦*{da} bs }}
      (App (App (App (Val (l @!! go.GoType.PointerType Machine.ty @!! go!"checkAct"))
        (Val #act)) (Val #size)) (Val #name))
    {{ (err : GoInterface), RET #err; l ↦{dm} m ∗ m.params' ↦{dp} p ∗ act ↦*{da} bs ∗
        ⌜err = interface.nil ↔ (bs.length = sint.nat size ∧ bs[0]? = some p.version')⌝ }} := by
  wp_start as ⟨#Hready, Hm, Hp, Hact⟩
  ihave %hl := typedPointsto_not_null _ _ _ $$ Hm
  iStructNamed Hm
  ihave %hlen := ownSlice_len $$ Hact
  wp_auto
  iunfold noiseReady at Hready
  icases Hready with ⟨#HState, #HSize, #HVersion, #HNames⟩
  iunfold errors.newVar at HSize
  icases HSize with ⟨%esz, #HSizeG, #HSizeS, #HSizeE⟩
  ihave %hp := typedPointsto_not_null _ _ _ $$ Hp
  iStructNamed Hp
  wp_if_destruct
  · obtain ⟨b0, rest, rfl⟩ : ∃ b0 rest, bs = b0 :: rest := by
      cases bs with
      | nil =>
        have h0 := hlen.1
        simp only [List.length_nil] at h0
        simp only [sint.nat, sint.Z] at h0 hsize
        omega
      | cons b0 rest => exact ⟨b0, rest, rfl⟩
    have z0 : sint.Z (W64 0) = 0 := by decide
    rw [ite_eq_left (by rw [z0]; omega : 0 ≤ sint.Z (W64 0) ∧ sint.Z (W64 0) < sint.Z act.len)]
    wp_apply wp_load_slice_index act _ (b0 :: rest) da b0 (by rw [z0]; omega) $$ [Hact] as Hact
    · iframe
      ipureintro
      rw [z0]
      rfl
    wp_if_destruct
    · ihave Hm : l ↦{dm} m $$ [symmetricState params initiator rand localStatic id localEphemeral
          remoteStatic remoteEphemeral step peerAuthenticated sendCipher recvCipher bodyLen]
      · iapply typedPointsto_combine _ _ _ hl
        simp only [TypedPointsto.typedPointstoDef]
        iframe
      ihave Hp : m.params' ↦{dp} p $$ [version scheme protocolName]
      · iapply typedPointsto_combine _ _ _ hp
        simp only [TypedPointsto.typedPointstoDef]
        iframe
      iapply HΦ
      iframe
      ipureintro
      simpa using hlen.1
    · iunfold errors.newVar at HVersion
      icases HVersion with ⟨%ever, #HVerG, #HVerS, #HVerE⟩
      wp_auto
      rw [ite_eq_left (by rw [z0]; omega : 0 ≤ sint.Z (W64 0) ∧ sint.Z (W64 0) < sint.Z act.len)]
      wp_apply wp_load_slice_index act _ (b0 :: rest) da b0 (by rw [z0]; omega) $$ [Hact] as Hact
      · iframe
        ipureintro
        rw [z0]
        rfl
      wp_apply wp_slice_literal (V := GoInterface) (t := go.any) _
      isplitr
      · ipureintro; rfl
      iintro %sl ⟨Hsl, -⟩
      simp only [show sint.nat (W64 (0 + 1)) = 1 by rfl, show sint.nat (W64 (0 + 1 + 1)) = 2 by rfl,
        show sint.nat (W64 (0 + 1 + 1 + 1)) = 3 by rfl, List.set_cons_succ, List.set_cons_zero]
      wp_apply fmt.wp_Errorf _ _ _ (DFrac.own 1) $$ [Hsl] as %err ⟨Hsl, -⟩
      · iframe
        iapply checkAct_args _ name ever _ _ _ _ _ (fmt.IntArgValue.uint8 b0)
          (fmt.IntArgValue.uint8 p.version') (by decide)
        iexact HVerE
      ihave Hm : l ↦{dm} m $$ [symmetricState params initiator rand localStatic id localEphemeral
          remoteStatic remoteEphemeral step peerAuthenticated sendCipher recvCipher bodyLen]
      · iapply typedPointsto_combine _ _ _ hl
        simp only [TypedPointsto.typedPointstoDef]
        iframe
      ihave Hp : m.params' ↦{dp} p $$ [version scheme protocolName]
      · iapply typedPointsto_combine _ _ _ hp
        simp only [TypedPointsto.typedPointstoDef]
        iframe
      iapply HΦ
      iframe
      ipureintro
      constructor
      · intro h; cases h
      · rintro ⟨-, h2⟩
        exfalso
        exact Hif (Option.some.inj h2)
  · wp_apply wp_slice_literal (V := GoInterface) (t := go.any) _
    isplitr
    · ipureintro; rfl
    iintro %sl ⟨Hsl, -⟩
    simp only [show sint.nat (W64 (0 + 1)) = 1 by rfl, show sint.nat (W64 (0 + 1 + 1)) = 2 by rfl,
      show sint.nat (W64 (0 + 1 + 1 + 1)) = 3 by rfl, List.set_cons_succ, List.set_cons_zero]
    wp_apply fmt.wp_Errorf _ _ _ (DFrac.own 1) $$ [Hsl] as %err ⟨Hsl, -⟩
    · iframe
      iapply checkAct_args _ name esz _ _ _ _ _ (fmt.IntArgValue.int act.len)
        (fmt.IntArgValue.int size) (by decide)
      iexact HSizeE
    wp_auto
    ihave Hm : l ↦{dm} m $$ [symmetricState params initiator rand localStatic id localEphemeral
        remoteStatic remoteEphemeral step peerAuthenticated sendCipher recvCipher bodyLen]
    · iapply typedPointsto_combine _ _ _ hl
      simp only [TypedPointsto.typedPointstoDef]
      iframe
    ihave Hp : m.params' ↦{dp} p $$ [version scheme protocolName]
    · iapply typedPointsto_combine _ _ _ hp
      simp only [TypedPointsto.typedPointstoDef]
      iframe
    iapply HΦ
    iframe
    ipureintro
    constructor
    · intro h; cases h
    · rintro ⟨h1, -⟩
      exfalso
      apply Hif
      rw [hlen.1] at h1
      have h2 := hlen.2
      simp only [sint.nat, sint.Z] at h1 h2 hsize
      apply BitVec.toInt_inj.mp
      omega

end
end Perennial
