import PqNoise.Correctness

/-!
# Hybrid KEMs

The Go code has two kinds of hybrid. pq-sphinx's (`kem.NewHybrid`) pair a
Diffie-Hellman KEM with ML-KEM: keys, seeds and ciphertexts are the first
scheme's followed by the second's, and the shared secret is a combiner of
both halves' secrets and the joint ciphertext. The `hybrid` package of this
repository follows the Noise ML-KEM draft: ML-KEM first, and the shared
secret is the two secrets concatenated, which is `concatComb` below. Both are
`hybrid` with a different first half and combiner. This file builds that hybrid over this project's
`KEM`, which adds public key encoding and parsing to pq-sphinx's, so that the
correctness theorem applies to every scheme shape the Go vectors use: a
single KEM, and a hybrid of two.

The construction and `hybrid_roundTrips` follow pq-sphinx's `Kem.lean`, with
the encoding laws added. The combiner is a parameter, so nothing depends on
it being the split-key PRF. `handshake_agrees_hybrid` is the conditional
correctness theorem for a hybrid, with the round trip of each half as the
hypotheses, which is the form that covers ML-KEM's failure rate. When both
halves are perfectly correct, `hybridCorrect` makes the hybrid a
`CorrectKEM` and `handshake_agrees_correct` applies.
-/

namespace PqNoise

/-- The Noise ML-KEM draft's combiner: the two secrets concatenated. The
ciphertext is not an input, since the handshake hashes it before MixKey. -/
def concatComb : Bytes → Bytes → Bytes → Bytes := fun s1 s2 _ => s1 ++ s2

/-- The hybrid of two KEMs under the combiner `comb`. -/
def hybrid (A B : KEM) (comb : Bytes → Bytes → Bytes → Bytes) : KEM where
  PublicKey := A.PublicKey × B.PublicKey
  SecretKey := A.SecretKey × B.SecretKey
  pkSize := A.pkSize + B.pkSize
  ctSize := A.ctSize + B.ctSize
  keySeedSize := A.keySeedSize + B.keySeedSize
  encSeedSize := A.encSeedSize + B.encSeedSize
  keygen seed :=
    if seed.length ≠ A.keySeedSize + B.keySeedSize then none
    else
      match A.keygen (seed.take A.keySeedSize), B.keygen (seed.drop A.keySeedSize) with
      | some (pa, sa), some (pb, sb) => some ((pa, pb), (sa, sb))
      | _, _ => none
  encaps pk seed :=
    if seed.length ≠ A.encSeedSize + B.encSeedSize then none
    else
      match A.encaps pk.1 (seed.take A.encSeedSize), B.encaps pk.2 (seed.drop A.encSeedSize) with
      | some (c1, s1), some (c2, s2) => some (c1 ++ c2, comb s1 s2 (c1 ++ c2))
      | _, _ => none
  decaps sk ct :=
    if ct.length ≠ A.ctSize + B.ctSize then none
    else
      match A.decaps sk.1 (ct.take A.ctSize), B.decaps sk.2 (ct.drop A.ctSize) with
      | some s1, some s2 => some (comb s1 s2 ct)
      | _, _ => none
  pkBytes pk := A.pkBytes pk.1 ++ B.pkBytes pk.2
  parsePk b :=
    if b.length ≠ A.pkSize + B.pkSize then none
    else
      match A.parsePk (b.take A.pkSize), B.parsePk (b.drop A.pkSize) with
      | some pa, some pb => some (pa, pb)
      | _, _ => none
  encaps_ct := by
    intro pk seed ct ss h
    split at h
    · contradiction
    · split at h
      · rename_i c1 s1 c2 s2 h1 h2
        simp only [Option.some.injEq, Prod.mk.injEq] at h
        rw [← h.1, List.length_append, A.encaps_ct _ _ _ _ h1, B.encaps_ct _ _ _ _ h2]
      · contradiction
  pkBytes_length := by
    intro pk
    simp [A.pkBytes_length, B.pkBytes_length]
  parsePk_pkBytes := by
    intro pk
    have hl := A.pkBytes_length pk.1
    simp [hl, B.pkBytes_length, List.take_left' hl, List.drop_left' hl, A.parsePk_pkBytes,
      B.parsePk_pkBytes]

/-- **Hybrid round trip.** If each half round trips, the hybrid does, for any
combiner. -/
theorem hybrid_roundTrips {A B : KEM} (comb : Bytes → Bytes → Bytes → Bytes)
    {pa : A.PublicKey} {sa : A.SecretKey} {pb : B.PublicKey} {sb : B.SecretKey}
    {seed : Bytes} (hA : A.RoundTrips pa sa (seed.take A.encSeedSize))
    (hB : B.RoundTrips pb sb (seed.drop A.encSeedSize)) :
    (hybrid A B comb).RoundTrips (pa, pb) (sa, sb) seed := by
  intro ct ss h
  simp only [hybrid] at h
  split at h
  · contradiction
  · split at h
    · rename_i c1 s1 c2 s2 h1 h2
      simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      have l1 := A.encaps_ct _ _ _ _ h1
      have l2 := B.encaps_ct _ _ _ _ h2
      simp [hybrid, l1, l2, List.take_left' l1, List.drop_left' l1, hA _ _ h1, hB _ _ h2]
    · contradiction

/-- The hybrid of two perfectly correct KEMs is perfectly correct. -/
def hybridCorrect (A B : CorrectKEM) (comb : Bytes → Bytes → Bytes → Bytes) :
    CorrectKEM where
  toKEM := hybrid A.toKEM B.toKEM comb
  correct := by
    intro keySeed pk sk hk seed
    simp only [hybrid] at hk
    split at hk
    · contradiction
    · split at hk
      · rename_i pa sa pb sb ha hb
        simp only [Option.some.injEq] at hk
        obtain ⟨rfl, rfl⟩ := hk
        exact hybrid_roundTrips comb (A.correct _ _ _ ha _) (B.correct _ _ _ hb _)
      · contradiction

/-- **Correctness for a hybrid, conditional form.** The hypotheses are the
round trips of each half of each of the three encapsulations: act two's to
the ephemeral key, act three's to the responder's static key, and act four's
to the initiator's static key. -/
theorem handshake_agrees_hybrid (KA KB : KEM) (comb : Bytes → Bytes → Bytes → Bytes)
    (A : AEAD) (hA : A.Correct) (H : HashOps) (hkdf3 : Hkdf3) (version : UInt8) (name : Bytes)
    (si sr : KeyPair (hybrid KA KB comb)) (σ : Seeds)
    {epk : (hybrid KA KB comb).PublicKey} {esk : (hybrid KA KB comb).SecretKey}
    (hn : σ.nonce.length = pskNonceSize)
    (hE : (hybrid KA KB comb).keygen σ.eKey = some (epk, esk))
    (h2 : ∃ c, (hybrid KA KB comb).encaps epk σ.e2 = some c)
    (h3 : ∃ c, (hybrid KA KB comb).encaps sr.pk σ.e3 = some c)
    (h4 : ∃ c, (hybrid KA KB comb).encaps si.pk σ.e4 = some c)
    (rt2a : KA.RoundTrips epk.1 esk.1 (σ.e2.take KA.encSeedSize))
    (rt2b : KB.RoundTrips epk.2 esk.2 (σ.e2.drop KA.encSeedSize))
    (rt3a : KA.RoundTrips sr.pk.1 sr.sk.1 (σ.e3.take KA.encSeedSize))
    (rt3b : KB.RoundTrips sr.pk.2 sr.sk.2 (σ.e3.drop KA.encSeedSize))
    (rt4a : KA.RoundTrips si.pk.1 si.sk.1 (σ.e4.take KA.encSeedSize))
    (rt4b : KB.RoundTrips si.pk.2 si.sk.2 (σ.e4.drop KA.encSeedSize)) :
    let S : Suite := ⟨hybrid KA KB comb, A, H, hkdf3, version, name⟩
    ∃ i r acts, handshake S si sr σ = some (i, r, acts) ∧
      i.tr.send = r.tr.recv ∧ i.tr.recv = r.tr.send ∧ i.tr.h = r.tr.h ∧
      r.rsClaimed = si.pk ∧ i.rs = sr.pk :=
  handshake_agrees ⟨hybrid KA KB comb, A, H, hkdf3, version, name⟩ hA si sr σ hn hE h2 h3 h4
    (hybrid_roundTrips comb rt2a rt2b) (hybrid_roundTrips comb rt3a rt3b)
    (hybrid_roundTrips comb rt4a rt4b)

end PqNoise
