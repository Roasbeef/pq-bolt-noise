import NonceModel
import PqNoise.Cipher

/-!
`cipherState.advance` against `Cipher.advance` of the Lean model
(`docs/formal/lean/PqNoise/Cipher.lean`): count one operation and rotate at
1000. The rotation itself, `rotateKey`, calls HKDF-SHA256 and
`chacha20poly1305.New`, whose bodies are outside the translation, and is
taken here as a specified callee (`RotateKeySpec`) whose body is not proved.
-/

namespace Perennial
noncomputable section
open Iris Iris.BI Iris.ProgramLogic Iris.Std Iris.ProofMode
open github_com.roasbeef.pq_bolt_noise

/-- The model's cipher state of a Go `cipherState`: the key, the salt and the
counter. The AEAD field is the key's cipher object and has no counterpart. -/
def toCipher [GooseExts] (c : cipherState) : PqNoise.Cipher :=
  { key := c.secretKey'.arr.map modelByte, salt := c.salt'.arr.map modelByte,
    n := c.nonce'.toNat }

variable [GooseExts] [GooseSemantics] [GooseInterp] [go_gctx : GoGlobalContext]
variable {hlc : HasLC} {GF : BundledGFunctors} [hG : HeapGS hlc GF]
variable [sem : go.Semantics] [package_sem : github_com.roasbeef.pq_bolt_noise.Assumptions]

/-- The specification `advance` assumes of `rotateKey`, whose body calls
HKDF and ChaCha20-Poly1305 and is not proved here: it leaves the model state
`Cipher.rotate` of the state it started from. -/
def RotateKeySpec (H : PqNoise.HashOps) : Prop :=
  ∀ (l : Loc) (c : cipherState),
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ l ↦ c }}
      (App (Val (l @!! go.GoType.PointerType cipherState.ty @!! go!"rotateKey")) (Val #()))
    {{ (c' : cipherState), RET #(); l ↦ c' ∗ ⌜toCipher c' = (toCipher c).rotate H⌝ }}

/-- `advance` leaves the model state `Cipher.advance H` of the state it
started from, given that `rotateKey` meets `RotateKeySpec H`. The counter
must not be at its 64-bit maximum, where Go wraps and the model does not;
every reachable state has a counter below 1000 (`Cipher.nonce_lt`). -/
theorem wp_advance (H : PqNoise.HashOps) (hrot : RotateKeySpec (GF := GF) H)
    (l : Loc) (c : cipherState) (h : c.nonce'.toNat + 1 < 2 ^ 64) :
    {{ isPkgInit (PROP := IProp GF) pkg_id.github_com.roasbeef.pq_bolt_noise ∗ l ↦ c }}
      (App (Val (l @!! go.GoType.PointerType cipherState.ty @!! go!"advance")) (Val #()))
    {{ (c' : cipherState), RET #(); l ↦ c' ∗ ⌜toCipher c' = (toCipher c).advance H⌝ }} := by
  wp_start as Hc
  ihave %hl := typedPointsto_not_null _ _ _ $$ Hc
  iStructNamed Hc
  wp_auto
  have hn : (c.nonce' + W64 1).toNat = c.nonce'.toNat + 1 := by
    rw [BitVec.toNat_add, show (W64 1).toNat = 1 by decide]
    omega
  ihave Hc : l ↦ { c with nonce' := c.nonce' + W64 1 } $$ [nonce secretKey salt aead]
  · iapply typedPointsto_combine _ _ _ hl
    simp only [TypedPointsto.typedPointstoDef]
    iframe
  wp_if_destruct
  · wp_apply hrot l { c with nonce' := c.nonce' + W64 1 } $$ [Hc] as %c' ⟨Hc, %hc'⟩
    · iexact Hc
    iapply HΦ
    iframe Hc
    ipureintro
    have h1000 : c.nonce'.toNat + 1 = 1000 := by
      rw [← hn, Hif]; decide
    rw [hc', PqNoise.Cipher.advance]
    simp only [toCipher, h1000, PqNoise.rotationInterval, ↓reduceIte]
    rfl
  · iapply HΦ
    iframe Hc
    ipureintro
    have h1000 : c.nonce'.toNat + 1 ≠ 1000 := by
      intro e
      apply Hif
      apply BitVec.eq_of_toNat_eq
      rw [hn, e]
      decide
    simp only [toCipher, PqNoise.Cipher.advance, PqNoise.rotationInterval, h1000, ↓reduceIte, hn]

end
end Perennial
