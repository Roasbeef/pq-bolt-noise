import PqNoise.Handshake

/-!
# Correctness: an honest run agrees

`handshake_agrees` is the conditional form. For any KEM, AEAD, hash and
three-output HKDF, if the nonce has its length and the three encapsulations
of an honest run succeed and each round trips under the key it was made for,
then the run completes, the initiator's sending cipher is the responder's
receiving cipher and the other way round, both ends hold the same final
handshake hash, the initiator has the responder's real static key, and the
responder has the initiator's real static key. The three round trips are the
hypotheses `rt2` (act two, to the initiator's ephemeral key), `rt3` (act
three, to the responder's static key) and `rt4` (act four, to the
initiator's static key). Act one has no encapsulation. For ML-KEM and every
hybrid containing it these are the events that a decapsulation failure bound
covers; nothing here bounds them.

`handshake_agrees_correct` is the unconditional form for a `CorrectKEM` with
keys from `keygen`, where the round trips are a law. It covers a
Diffie-Hellman KEM, which pq-sphinx's `KemDH.lean` shows is a `CorrectKEM`.

The AEAD laws used are the two of `AEAD`: decryption inverts encryption, and
a ciphertext is its plaintext's length plus the tag. The hash and the HKDF
are arbitrary; the initiator's transport id check passes because both ends
compute the id from the same bytes.

The proof goes one act at a time: each lemma says that if both ends hold the
same symmetric state before an act, the receiver accepts what the sender
built and both hold the same symmetric state after it.
-/

namespace PqNoise

variable (S : Suite)

/-- Act one is accepted and both ends agree after it, given that the
initiator was built with the responder's transport id. -/
theorem act1_ok (hA : S.A.Correct) (i0 : State S .initiator .start) (r0 : State S .responder .start)
    (hs : i0.sym = r0.sym) (hid : i0.id = r0.id) {n eK a : Bytes}
    {i1 : State S .initiator .act1} (hg : genAct1 S i0 n eK = some (a, i1)) :
    ∃ r1 : State S .responder .act1, recvAct1 S r0 a = some r1 ∧ r1.sym = i1.sym ∧
      r1.s = r0.s ∧ S.K.keygen eK = some (r1.re, i1.e) ∧ i1.s = i0.s ∧ i1.id = i0.id := by
  simp only [genAct1] at hg
  split at hg
  · rename_i hn
    split at hg
    · contradiction
    · rename_i epk esk hkg
      simp only [Option.some.injEq, Prod.mk.injEq] at hg
      obtain ⟨rfl, rfl⟩ := hg
      refine ⟨⟨_, r0.s, epk⟩, ?_, rfl, rfl, hkg, rfl, rfl⟩
      simp only [recvAct1]
      rw [parseAct_build]
      · simp only [← hs, ← hid, Sym.decrypt_encrypt S.H S.A hA, S.K.parsePk_pkBytes]
      · refine ⟨hn, S.K.pkBytes_length _, ?_, trivial⟩
        rw [Sym.encrypt_length]; rfl
  · contradiction

/-- Act two is accepted, both ends agree after it, and the initiator holds
the responder's static key, given that it was built with that key's
transport id. -/
theorem act2_ok (hA : S.A.Correct) (r1 : State S .responder .act1) (i1 : State S .initiator .act1)
    (hs : r1.sym = i1.sym) (hid : i1.id = transportId S (S.K.pkBytes r1.s.pk)) {e2 a : Bytes}
    {r2 : State S .responder .act2} (hg : genAct2 S r1 e2 = some (a, r2))
    (rt : S.K.RoundTrips r1.re i1.e e2) :
    ∃ i2 : State S .initiator .act2, recvAct2 S i1 a = some i2 ∧ i2.sym = r2.sym ∧
      r2.s = r1.s ∧ i2.s = i1.s ∧ i2.rs = r1.s.pk := by
  simp only [genAct2] at hg
  split at hg
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at hg
    obtain ⟨rfl, rfl⟩ := hg
    have hd : S.K.decaps i1.e ct = some ss := rt ct ss he
    refine ⟨⟨_, i1.s, r1.s.pk⟩, ?_, rfl, rfl, rfl, rfl⟩
    simp only [recvAct2]
    rw [parseAct_build]
    · simp only [hd, ← hs, Sym.decrypt_encrypt S.H S.A hA, hid, ↓reduceIte,
        S.K.parsePk_pkBytes]
    · refine ⟨S.K.encaps_ct _ _ _ _ he, ?_, ?_, trivial⟩
      · rw [Sym.encrypt_length, S.K.pkBytes_length]
      · rw [Sym.encrypt_length]; rfl

/-- Act three is accepted, both ends agree after it, and the responder
learns the initiator's static key, given that the initiator encapsulated to
the responder's own key. -/
theorem act3_ok (hA : S.A.Correct) (i2 : State S .initiator .act2) (r2 : State S .responder .act2)
    (hs : i2.sym = r2.sym) (hk : i2.rs = r2.s.pk) {e3 a : Bytes}
    {i3 : State S .initiator .act3} (hg : genAct3 S i2 e3 = some (a, i3))
    (rt : S.K.RoundTrips r2.s.pk r2.s.sk e3) :
    ∃ r3 : State S .responder .act3, recvAct3 S r2 a = some r3 ∧ r3.sym = i3.sym ∧
      r3.rs = i2.s.pk ∧ i3.s = i2.s ∧ i3.rs = i2.rs := by
  simp only [genAct3] at hg
  split at hg
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at hg
    obtain ⟨rfl, rfl⟩ := hg
    have hd : S.K.decaps r2.s.sk ct = some ss := rt ct ss (hk ▸ he)
    refine ⟨⟨_, i2.s.pk⟩, ?_, rfl, rfl, rfl, rfl⟩
    simp only [recvAct3]
    rw [parseAct_build]
    · simp only [← hs, Sym.decrypt_encrypt S.H S.A hA, hd, S.K.parsePk_pkBytes]
    · refine ⟨?_, ?_, ?_, trivial⟩
      · rw [Sym.encrypt_length, S.K.encaps_ct _ _ _ _ he]
      · rw [Sym.encrypt_length, S.K.pkBytes_length]
      · rw [Sym.encrypt_length]; rfl

/-- Act four is accepted, and the two ends' transport ciphers and final
hashes match. -/
theorem act4_ok (hA : S.A.Correct) (r3 : State S .responder .act3) (i3 : State S .initiator .act3)
    (hs : r3.sym = i3.sym) {e4 a : Bytes} {r4 : State S .responder .done}
    (hg : genAct4 S r3 e4 = some (a, r4)) (rt : S.K.RoundTrips r3.rs i3.s.sk e4) :
    ∃ i4 : State S .initiator .done, recvAct4 S i3 a = some i4 ∧
      i4.tr.send = r4.tr.recv ∧ i4.tr.recv = r4.tr.send ∧ i4.tr.h = r4.tr.h ∧
      i4.rs = i3.rs ∧ r4.rsClaimed = r3.rs := by
  simp only [genAct4] at hg
  split at hg
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at hg
    obtain ⟨rfl, rfl⟩ := hg
    have hd : S.K.decaps i3.s.sk ct = some ss := rt ct ss he
    have hl : HasLengths [(r3.sym.encryptAndHash S.A.toAeadOps S.H ct).1,
        (((r3.sym.encryptAndHash S.A.toAeadOps S.H ct).2.mixKey S.H ss).encryptAndHash
          S.A.toAeadOps S.H []).1] (lens4 S) := by
      refine ⟨?_, ?_, trivial⟩
      · rw [Sym.encrypt_length, S.K.encaps_ct _ _ _ _ he]
      · rw [Sym.encrypt_length]; rfl
    refine ⟨⟨⟨_, _, _⟩, i3.rs⟩, ?_, rfl, rfl, rfl, rfl, rfl⟩
    simp only [recvAct4, parseAct_build _ _ _ hl, ← hs, Sym.decrypt_encrypt S.H S.A hA, hd]

/-- **Correctness, conditional form.** If the nonce has its length and the
three encapsulations of an honest run succeed and round trip, the run
completes with matching transport ciphers, the same final handshake hash on
both ends, the responder's static key at the initiator, and the initiator's
static key at the responder. -/
theorem handshake_agrees (hA : S.A.Correct) (si sr : KeyPair S.K) (σ : Seeds)
    {epk : S.K.PublicKey} {esk : S.K.SecretKey}
    (hn : σ.nonce.length = pskNonceSize)
    (hE : S.K.keygen σ.eKey = some (epk, esk))
    (h2 : ∃ c, S.K.encaps epk σ.e2 = some c)
    (h3 : ∃ c, S.K.encaps sr.pk σ.e3 = some c)
    (h4 : ∃ c, S.K.encaps si.pk σ.e4 = some c)
    (rt2 : S.K.RoundTrips epk esk σ.e2)
    (rt3 : S.K.RoundTrips sr.pk sr.sk σ.e3)
    (rt4 : S.K.RoundTrips si.pk si.sk σ.e4) :
    ∃ i r acts, handshake S si sr σ = some (i, r, acts) ∧
      i.tr.send = r.tr.recv ∧ i.tr.recv = r.tr.send ∧ i.tr.h = r.tr.h ∧
      r.rsClaimed = si.pk ∧ i.rs = sr.pk := by
  obtain ⟨⟨ct2, ss2⟩, he2⟩ := h2
  obtain ⟨⟨ct3, ss3⟩, he3⟩ := h3
  obtain ⟨⟨ct4, ss4⟩, he4⟩ := h4
  -- Act one.
  have g1 : ∃ a1 i1, genAct1 S (initiator S si (transportId S (S.K.pkBytes sr.pk))) σ.nonce
      σ.eKey = some (a1, i1) := by
    simp only [genAct1, initiator, hn, hE, ↓reduceIte]
    exact ⟨_, _, rfl⟩
  obtain ⟨a1, i1, g1⟩ := g1
  obtain ⟨r1, hr1, hs1, hr1s, hk1, hi1s, hi1id⟩ :=
    act1_ok S hA (initiator S si (transportId S (S.K.pkBytes sr.pk))) (responder S sr) rfl rfl g1
  have he : i1.e = esk ∧ r1.re = epk := by
    rw [hE] at hk1
    simp only [Option.some.injEq, Prod.mk.injEq] at hk1
    exact ⟨hk1.2.symm, hk1.1.symm⟩
  -- Act two.
  have g2 : ∃ a2 r2, genAct2 S r1 σ.e2 = some (a2, r2) := by
    simp only [genAct2, he.2, he2]
    exact ⟨_, _, rfl⟩
  obtain ⟨a2, r2, g2⟩ := g2
  obtain ⟨i2, hi2, hs2, hr2s, hi2s, hi2rs⟩ :=
    act2_ok S hA r1 i1 hs1 (by rw [hi1id, hr1s]; rfl) g2 (by rw [he.1, he.2]; exact rt2)
  -- Act three.
  have g3 : ∃ a3 i3, genAct3 S i2 σ.e3 = some (a3, i3) := by
    simp only [genAct3, hi2rs, hr1s, responder, he3]
    exact ⟨_, _, rfl⟩
  obtain ⟨a3, i3, g3⟩ := g3
  obtain ⟨r3, hr3, hs3, hrs3, hi3s, hi3rs⟩ :=
    act3_ok S hA i2 r2 hs2 (by rw [hi2rs, hr2s]) g3 (by rw [hr2s, hr1s]; exact rt3)
  -- Act four.
  have g4 : ∃ a4 r4, genAct4 S r3 σ.e4 = some (a4, r4) := by
    simp only [genAct4, hrs3, hi2s, hi1s, initiator, he4]
    exact ⟨_, _, rfl⟩
  obtain ⟨a4, r4, g4⟩ := g4
  obtain ⟨i4, hi4, hk, hk', hh, hirs, hrc⟩ := act4_ok S hA r3 i3 hs3 g4
    (by rw [hrs3, hi3s, hi2s, hi1s]; exact rt4)
  refine ⟨i4, r4, [a1, a2, a3, a4], ?_, hk, hk', hh, ?_, ?_⟩
  · simp [handshake, g1, hr1, g2, hi2, g3, hr3, g4, hi4]
  · rw [hrc, hrs3, hi2s, hi1s]; rfl
  · rw [hirs, hi3rs, hi2rs, hr1s]; rfl

/-- **Correctness for a perfectly correct KEM.** With every key pair derived
by `keygen`, the run completes and agrees whenever the nonce has its length
and the encapsulations succeed; no round trip is assumed. -/
theorem handshake_agrees_correct (K : CorrectKEM) (A : AEAD) (hA : A.Correct) (H : HashOps)
    (hkdf3 : Hkdf3) (version : UInt8) (name : Bytes)
    (si sr : KeyPair K.toKEM) (σ : Seeds) (ki kr : Bytes)
    (hki : K.keygen ki = some (si.pk, si.sk)) (hkr : K.keygen kr = some (sr.pk, sr.sk))
    {epk : K.PublicKey} {esk : K.SecretKey}
    (hn : σ.nonce.length = pskNonceSize)
    (hE : K.keygen σ.eKey = some (epk, esk))
    (h2 : ∃ c, K.encaps epk σ.e2 = some c)
    (h3 : ∃ c, K.encaps sr.pk σ.e3 = some c)
    (h4 : ∃ c, K.encaps si.pk σ.e4 = some c) :
    let S : Suite := ⟨K.toKEM, A, H, hkdf3, version, name⟩
    ∃ i r acts, handshake S si sr σ = some (i, r, acts) ∧
      i.tr.send = r.tr.recv ∧ i.tr.recv = r.tr.send ∧ i.tr.h = r.tr.h ∧
      r.rsClaimed = si.pk ∧ i.rs = sr.pk :=
  handshake_agrees ⟨K.toKEM, A, H, hkdf3, version, name⟩ hA si sr σ hn hE h2 h3 h4
    (K.correct _ _ _ hE _) (K.correct _ _ _ hkr _) (K.correct _ _ _ hki _)

end PqNoise
