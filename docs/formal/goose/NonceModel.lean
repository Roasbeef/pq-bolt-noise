import Nonce
import PqNoiseHarness.ChaChaPoly

namespace Perennial

/-- A Go byte as a byte of the Lean model. -/
def modelByte (b : w8) : UInt8 := UInt8.ofBitVec b

/-- Perennial's little-endian split, read as model bytes, is the harness's
`natLe` digit list. -/
theorem split_model (k w : Nat) :
    (LittleEndian.split k w).map modelByte =
      (List.range k).map fun i => ((w >>> (8 * i)) % 256).toUInt8 := by
  induction k generalizing w with
  | zero => rfl
  | succ k ih =>
    rw [LittleEndian.split, List.map_cons, ih, List.range_succ_eq_map, List.map_cons,
      List.map_map]
    congr 1
    · simp only [modelByte, Nat.mul_zero, Nat.shiftRight_zero]
      apply UInt8.toNat_inj.mp
      simp [UInt8.toNat_ofNat]
    · apply List.map_congr_left
      intro i _
      simp only [Function.comp, Nat.shiftRight_eq_div_pow, Nat.div_div_eq_div_mul]
      rw [show 256 * 2 ^ (8 * i) = 2 ^ (8 * (i + 1)) by
        rw [Nat.mul_succ, Nat.pow_add, Nat.mul_comm]]

end Perennial

namespace Perennial

/-- **The Go nonce is the model's nonce.** The twelve bytes `nonceBytes`
returns, by `wp_nonceBytes`, are the bytes of `Harness.nonce`, the encoding
the Lean harness uses to run ChaCha20-Poly1305 against the Go vectors. -/
theorem nonceBytes_model (n : w64) :
    (List.replicate 4 (W8 0) ++ u64Le n).map modelByte =
      (PqNoise.Harness.nonce n.toNat).data.toList := by
  rw [List.map_append, u64Le_unseal, u64LeDef, split_model]
  rfl

end Perennial
