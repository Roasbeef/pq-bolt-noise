import PqNoise.Transcript

/-!
# An altered act is rejected, or a named event happened

For each act, take a receiver in some state and an act `a` it accepts, such
as the honest act the other end built (`Correctness.lean` shows the receiver
accepts that one). The theorems here say what it takes for the same receiver
to accept a different act `a'` of any content, which covers every single
altered byte.

* `recvAct1_altered` and `recvAct2_altered`: the receiver accepts `a'` only
  if one of the hash inputs it computes from `a'` collides with the
  corresponding input from `a` (`Collision1`, `Collision2`), or the AEAD
  accepts a (key, counter, associated data, ciphertext) query different from
  the one it accepted for `a` (`Forgery1`, `Forgery2`). Act one's nonce and
  ephemeral key, and act two's ciphertext, are sent in the clear and reach
  the AEAD only through the hash.
* `recvAct3_altered` and `recvAct4_altered`: the second event alone. The
  fields of acts three and four are AEAD ciphertexts, so no hash collision is
  needed: the first changed field is decrypted under the receiver's own key
  and associated data.
* `recvAct2_wrong_id`: the initiator's act two reader returns `none` when the
  static key it decrypts does not hash to the transport id it was built
  with, however the rest of the act verifies. This is the check that keeps
  act three, which carries the initiator's own static key, from being
  encrypted to a key the initiator did not ask for.

Each event is stated about the specific values the two acts produce, not as
a universal law, because a universal authenticity law is false of every real
AEAD (anyone can encrypt under any key) and contradicts `AEAD.Correct`. When
`a` is the honest act, the forgery event is the one an INT-CTXT bound
covers: a ciphertext accepted under a key and associated data for which the
honest sender produced a different one, or nothing at all. That bound needs
the receiver's key to be unknown to whoever altered the act, which depends on
the secrecy of the KEM shared secret. That is a computational argument and
is not made here.

`recvAct*_rejects` restate the results with the absence of both events as
the named hypotheses `NoCollision*` and `Authentic*`. `alter_version` shows a
change to the version byte is rejected with no hypothesis at all, and
`set_ne` that changing one byte to a different value gives a different act.
-/

namespace PqNoise

variable (S : Suite)

/-- What the AEAD is asked to open: key, counter, associated data,
ciphertext. -/
def Sym.query (s : Sym) (c : Bytes) : Bytes × Nat × Bytes × Bytes :=
  (s.c.key, s.c.n, s.h, c)

/-- The AEAD accepts a query. -/
def Accepts (A : AeadOps) (q : Bytes × Nat × Bytes × Bytes) : Prop :=
  (A.dec q.1 q.2.1 q.2.2.1 q.2.2.2).isSome

/-- The AEAD accepted two different queries. -/
def Forged (A : AeadOps) (q q' : Bytes × Nat × Bytes × Bytes) : Prop :=
  Accepts A q ∧ Accepts A q' ∧ q ≠ q'

theorem accepts_of_decrypt {A : AeadOps} {H : HashOps} {s s' : Sym} {c pt : Bytes}
    (h : s.decryptAndHash A H c = some (pt, s')) : Accepts A (s.query c) := by
  simp [Accepts, Sym.query, (Sym.decrypt_h A H h).2.2.2]

/-! ## Act one -/

/-- The symmetric state under which the responder opens act one's tag. -/
def sym1 (st : State S .responder .start) (r e : Bytes) : Sym :=
  (mixPsk S st.sym st.id r).mixHash S.H e

/-- A hash input the responder computes from act `a'` collides with the
corresponding one from `a`. Both start from the hash after the pre-shared
key, which is the same for every act. -/
def Collision1 (st : State S .responder .start) (a a' : Bytes) : Prop :=
  ∃ r e c r' e' c', parseAct S.version (lens1 S) a = some [r, e, c] ∧
    parseAct S.version (lens1 S) a' = some [r', e', c'] ∧
    (Collides S.H ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r)
        ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r') ∨
      Collides S.H (S.H.hash ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r) ++ e)
        (S.H.hash ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r') ++ e'))

/-- The responder's AEAD accepted act `a'`'s tag at a query other than the
one for `a`. -/
def Forgery1 (st : State S .responder .start) (a a' : Bytes) : Prop :=
  ∃ r e c r' e' c', parseAct S.version (lens1 S) a = some [r, e, c] ∧
    parseAct S.version (lens1 S) a' = some [r', e', c'] ∧
    Forged S.A.toAeadOps ((sym1 S st r e).query c) ((sym1 S st r' e').query c')

theorem recvAct1_inv {st : State S .responder .start} {a : Bytes}
    {st' : State S .responder .act1} (h : recvAct1 S st a = some st') :
    ∃ r e c, parseAct S.version (lens1 S) a = some [r, e, c] ∧
      Accepts S.A.toAeadOps ((sym1 S st r e).query c) := by
  simp only [recvAct1] at h
  split at h
  · rename_i r e c hp
    split at h
    · contradiction
    · rename_i pt sym hdec
      exact ⟨r, e, c, hp, accepts_of_decrypt hdec⟩
  · contradiction

/-- **Act one.** If the responder accepts two different acts from the same
state, a hash input collides or the AEAD accepted a different query. -/
theorem recvAct1_altered {st : State S .responder .start} {a a' : Bytes}
    {s1 s1' : State S .responder .act1} (h : recvAct1 S st a = some s1)
    (h' : recvAct1 S st a' = some s1') (hne : a' ≠ a) :
    Collision1 S st a a' ∨ Forgery1 S st a a' := by
  obtain ⟨r, e, c, hp, hq⟩ := recvAct1_inv S h
  obtain ⟨r', e', c', hp', hq'⟩ := recvAct1_inv S h'
  by_cases hqq : (sym1 S st r e).query c = (sym1 S st r' e').query c'
  · simp only [Sym.query, sym1, mixPsk, Sym.mixHash, Sym.mixKey, Prod.mk.injEq] at hqq
    obtain ⟨-, -, had, rfl⟩ := hqq
    have hl := (build_of_parseAct hp).2
    have hl' := (build_of_parseAct hp').2
    have hel : e.length = e'.length := hl.2.1.trans hl'.2.1.symm
    by_cases hin : S.H.hash ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r) ++ e =
        S.H.hash ((st.sym.mixKeyAndHash S.H S.hkdf3 st.id).h ++ r') ++ e'
    · obtain ⟨hh, rfl⟩ := List.append_inj' hin hel
      by_cases hr : r = r'
      · subst hr
        exact absurd ((build_of_parseAct hp').1.trans (build_of_parseAct hp).1.symm) hne
      · exact Or.inl ⟨r, e, c, r', e, c, hp, hp', Or.inl
          ⟨fun hx => hr (List.append_cancel_left hx), hh⟩⟩
    · exact Or.inl ⟨r, e, c, r', e', c, hp, hp', Or.inr ⟨hin, had⟩⟩
  · exact Or.inr ⟨r, e, c, r', e', c', hp, hp', hq, hq', hqq⟩

/-! ## Act two -/

/-- The symmetric state under which the initiator opens act two's encrypted
static key. -/
def sym2 (st : State S .initiator .act1) (ct ss : Bytes) : Sym :=
  (st.sym.mixHash S.H ct).mixKey S.H ss

/-- The initiator's hash of act `a'`'s ciphertext collides with that of
`a`'s. -/
def Collision2 (st : State S .initiator .act1) (a a' : Bytes) : Prop :=
  ∃ ct c t ct' c' t', parseAct S.version (lens2 S) a = some [ct, c, t] ∧
    parseAct S.version (lens2 S) a' = some [ct', c', t'] ∧
    Collides S.H (st.sym.h ++ ct) (st.sym.h ++ ct')

/-- The initiator's AEAD accepted a field of act `a'` at a query other than
the one for `a`: the encrypted static key, or, that field being unchanged,
the tag. -/
def Forgery2 (st : State S .initiator .act1) (a a' : Bytes) : Prop :=
  ∃ ct c t ct' c' t' ss ss', parseAct S.version (lens2 S) a = some [ct, c, t] ∧
    parseAct S.version (lens2 S) a' = some [ct', c', t'] ∧
    S.K.decaps st.e ct = some ss ∧ S.K.decaps st.e ct' = some ss' ∧
    (Forged S.A.toAeadOps ((sym2 S st ct ss).query c) ((sym2 S st ct' ss').query c') ∨
      ∃ p s, (sym2 S st ct ss).decryptAndHash S.A.toAeadOps S.H c = some (p, s) ∧
        Forged S.A.toAeadOps (s.query t) (s.query t'))

theorem recvAct2_inv {st : State S .initiator .act1} {a : Bytes}
    {st' : State S .initiator .act2} (h : recvAct2 S st a = some st') :
    ∃ ct c t ss p s, parseAct S.version (lens2 S) a = some [ct, c, t] ∧
      S.K.decaps st.e ct = some ss ∧
      (sym2 S st ct ss).decryptAndHash S.A.toAeadOps S.H c = some (p, s) ∧
      Accepts S.A.toAeadOps ((sym2 S st ct ss).query c) ∧
      Accepts S.A.toAeadOps (s.query t) := by
  simp only [recvAct2] at h
  split at h
  · rename_i ct c t hp
    split at h
    · contradiction
    · rename_i ss hd
      split at h
      · contradiction
      · rename_i p s hd1
        split at h
        · contradiction
        · rename_i pt sym hd2
          exact ⟨ct, c, t, ss, p, s, hp, hd, hd1, accepts_of_decrypt hd1,
            accepts_of_decrypt hd2⟩
  · contradiction

/-- **Act two.** If the initiator accepts two different acts from the same
state, a hash input collides or the AEAD accepted a different query. -/
theorem recvAct2_altered {st : State S .initiator .act1} {a a' : Bytes}
    {s2 s2' : State S .initiator .act2} (h : recvAct2 S st a = some s2)
    (h' : recvAct2 S st a' = some s2') (hne : a' ≠ a) :
    Collision2 S st a a' ∨ Forgery2 S st a a' := by
  obtain ⟨ct, c, t, ss, p, s, hp, hd, hd1, hq1, hq2⟩ := recvAct2_inv S h
  obtain ⟨ct', c', t', ss', p', s', hp', hd', hd1', hq1', hq2'⟩ := recvAct2_inv S h'
  by_cases hqq : (sym2 S st ct ss).query c = (sym2 S st ct' ss').query c'
  · have hqq' := hqq
    simp only [Sym.query, sym2, Sym.mixHash, Sym.mixKey, Prod.mk.injEq] at hqq'
    obtain ⟨-, -, had, rfl⟩ := hqq'
    by_cases hct : ct = ct'
    · subst hct
      rw [hd] at hd'
      obtain rfl := Option.some.inj hd'
      rw [hd1] at hd1'
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj hd1')
      refine Or.inr ⟨ct, c, t, ct, c, t', ss, ss, hp, hp', hd, hd, Or.inr
        ⟨p, s, hd1, hq2, hq2', fun hq => ?_⟩⟩
      simp only [Sym.query, Prod.mk.injEq] at hq
      obtain ⟨-, -, -, rfl⟩ := hq
      exact hne ((build_of_parseAct hp').1.trans (build_of_parseAct hp).1.symm)
    · exact Or.inl ⟨ct, c, t, ct', c, t', hp, hp',
        fun hx => hct (List.append_cancel_left hx), had⟩
  · exact Or.inr ⟨ct, c, t, ct', c', t', ss, ss', hp, hp', hd, hd', Or.inl ⟨hq1, hq1', hqq⟩⟩

/-- **The initiator refuses a key with another transport id.** If act two's
encrypted static key decrypts to bytes whose transport id is not the one the
initiator was built with, `recvAct2` returns `none`, however the rest of the
act verifies. -/
theorem recvAct2_wrong_id {st : State S .initiator .act1} {a ct c t ss spk p : Bytes}
    {s1 s2 : Sym} (hp : parseAct S.version (lens2 S) a = some [ct, c, t])
    (hd : S.K.decaps st.e ct = some ss)
    (h1 : (sym2 S st ct ss).decryptAndHash S.A.toAeadOps S.H c = some (spk, s1))
    (h2 : s1.decryptAndHash S.A.toAeadOps S.H t = some (p, s2))
    (hid : transportId S spk ≠ st.id) : recvAct2 S st a = none := by
  simp only [sym2] at h1
  simp only [recvAct2, hp, hd, h1, h2, hid, ↓reduceIte]

/-! ## Act three -/

/-- The responder's AEAD accepted a field of act `a'` at a query other than
the one for `a`: the encrypted ciphertext, or, that being unchanged, the
encrypted static key, or, both being unchanged, the tag. -/
def Forgery3 (st : State S .responder .act2) (a a' : Bytes) : Prop :=
  ∃ c1 c2 t c1' c2' t', parseAct S.version (lens3 S) a = some [c1, c2, t] ∧
    parseAct S.version (lens3 S) a' = some [c1', c2', t'] ∧
    (Forged S.A.toAeadOps (st.sym.query c1) (st.sym.query c1') ∨
      ∃ ct s ss, st.sym.decryptAndHash S.A.toAeadOps S.H c1 = some (ct, s) ∧
        S.K.decaps st.s.sk ct = some ss ∧
        (Forged S.A.toAeadOps ((s.mixKey S.H ss).query c2) ((s.mixKey S.H ss).query c2') ∨
          ∃ p s', (s.mixKey S.H ss).decryptAndHash S.A.toAeadOps S.H c2 = some (p, s') ∧
            Forged S.A.toAeadOps (s'.query t) (s'.query t')))

theorem recvAct3_inv {st : State S .responder .act2} {a : Bytes}
    {st' : State S .responder .act3} (h : recvAct3 S st a = some st') :
    ∃ c1 c2 t ct s ss p s', parseAct S.version (lens3 S) a = some [c1, c2, t] ∧
      st.sym.decryptAndHash S.A.toAeadOps S.H c1 = some (ct, s) ∧
      S.K.decaps st.s.sk ct = some ss ∧
      (s.mixKey S.H ss).decryptAndHash S.A.toAeadOps S.H c2 = some (p, s') ∧
      Accepts S.A.toAeadOps (st.sym.query c1) ∧
      Accepts S.A.toAeadOps ((s.mixKey S.H ss).query c2) ∧
      Accepts S.A.toAeadOps (s'.query t) := by
  simp only [recvAct3] at h
  split at h
  · rename_i c1 c2 t hp
    split at h
    · contradiction
    · rename_i ct s hd1
      split at h
      · contradiction
      · rename_i ss hk
        split at h
        · contradiction
        · rename_i p s' hd2
          split at h
          · contradiction
          · rename_i pt sym hd3
            exact ⟨c1, c2, t, ct, s, ss, p, s', hp, hd1, hk, hd2, accepts_of_decrypt hd1,
              accepts_of_decrypt hd2, accepts_of_decrypt hd3⟩
  · contradiction

/-- **Act three.** If the responder accepts two different acts from the same
state, the AEAD accepted a different query. -/
theorem recvAct3_altered {st : State S .responder .act2} {a a' : Bytes}
    {s3 s3' : State S .responder .act3} (h : recvAct3 S st a = some s3)
    (h' : recvAct3 S st a' = some s3') (hne : a' ≠ a) : Forgery3 S st a a' := by
  obtain ⟨c1, c2, t, ct, s, ss, p, s2, hp, hd1, hk, hd2, hq1, hq2, hq3⟩ := recvAct3_inv S h
  obtain ⟨c1', c2', t', ct', s', ss', p', s2', hp', hd1', hk', hd2', hq1', hq2', hq3'⟩ :=
    recvAct3_inv S h'
  refine ⟨c1, c2, t, c1', c2', t', hp, hp', ?_⟩
  by_cases hc1 : c1 = c1'
  · subst hc1
    rw [hd1] at hd1'
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj hd1')
    rw [hk] at hk'
    obtain rfl := Option.some.inj hk'
    refine Or.inr ⟨ct, s, ss, hd1, hk, ?_⟩
    by_cases hc2 : c2 = c2'
    · subst hc2
      rw [hd2] at hd2'
      obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj hd2')
      refine Or.inr ⟨p, s2, hd2, hq3, hq3', fun hq => ?_⟩
      simp only [Sym.query, Prod.mk.injEq] at hq
      obtain ⟨-, -, -, rfl⟩ := hq
      exact hne ((build_of_parseAct hp').1.trans (build_of_parseAct hp).1.symm)
    · exact Or.inl ⟨hq2, hq2', fun hq => hc2 (by simp [Sym.query] at hq; exact hq)⟩
  · exact Or.inl ⟨hq1, hq1', fun hq => hc1 (by simp [Sym.query] at hq; exact hq)⟩

/-! ## Act four -/

/-- The initiator's AEAD accepted a field of act `a'` at a query other than
the one for `a`: the encrypted ciphertext, or, if that was unchanged, the
tag. -/
def Forgery4 (st : State S .initiator .act3) (a a' : Bytes) : Prop :=
  ∃ c t c' t', parseAct S.version (lens4 S) a = some [c, t] ∧
    parseAct S.version (lens4 S) a' = some [c', t'] ∧
    (Forged S.A.toAeadOps (st.sym.query c) (st.sym.query c') ∨
      ∃ ct s ss, st.sym.decryptAndHash S.A.toAeadOps S.H c = some (ct, s) ∧
        S.K.decaps st.s.sk ct = some ss ∧
        Forged S.A.toAeadOps ((s.mixKey S.H ss).query t) ((s.mixKey S.H ss).query t'))

theorem recvAct4_inv {st : State S .initiator .act3} {a : Bytes}
    {st' : State S .initiator .done} (h : recvAct4 S st a = some st') :
    ∃ c t ct s ss, parseAct S.version (lens4 S) a = some [c, t] ∧
      st.sym.decryptAndHash S.A.toAeadOps S.H c = some (ct, s) ∧
      S.K.decaps st.s.sk ct = some ss ∧
      Accepts S.A.toAeadOps (st.sym.query c) ∧
      Accepts S.A.toAeadOps ((s.mixKey S.H ss).query t) := by
  simp only [recvAct4] at h
  split at h
  · rename_i c t hp
    split at h
    · contradiction
    · rename_i ct s hd1
      split at h
      · contradiction
      · rename_i ss hd
        split at h
        · contradiction
        · rename_i pt sym hd2
          exact ⟨c, t, ct, s, ss, hp, hd1, hd, accepts_of_decrypt hd1,
            accepts_of_decrypt hd2⟩
  · contradiction

/-- **Act four.** If the initiator accepts two different acts from the same
state, the AEAD accepted a different query. -/
theorem recvAct4_altered {st : State S .initiator .act3} {a a' : Bytes}
    {s4 s4' : State S .initiator .done} (h : recvAct4 S st a = some s4)
    (h' : recvAct4 S st a' = some s4') (hne : a' ≠ a) : Forgery4 S st a a' := by
  obtain ⟨c, t, ct, s, ss, hp, hd, hk, hq1, hq2⟩ := recvAct4_inv S h
  obtain ⟨c', t', ct', s', ss', hp', hd', hk', hq1', hq2'⟩ := recvAct4_inv S h'
  refine ⟨c, t, c', t', hp, hp', ?_⟩
  by_cases hc : c = c'
  · subst hc
    rw [hd] at hd'
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj hd')
    rw [hk] at hk'
    obtain rfl := Option.some.inj hk'
    refine Or.inr ⟨ct, s, ss, hd, hk, hq2, hq2', fun hq => ?_⟩
    simp only [Sym.query, Prod.mk.injEq] at hq
    obtain ⟨-, -, -, rfl⟩ := hq
    exact hne ((build_of_parseAct hp').1.trans (build_of_parseAct hp).1.symm)
  · exact Or.inl ⟨hq1, hq1', fun hq => hc (by simp [Sym.query] at hq; exact hq)⟩

/-! ## The named-hypothesis form -/

/-- No hash input the responder computes from `a'` in act one collides with
the one from `a`. -/
def NoCollision1 (st : State S .responder .start) (a a' : Bytes) : Prop :=
  ¬ Collision1 S st a a'

/-- AEAD authenticity at act one, for these two acts. -/
def Authentic1 (st : State S .responder .start) (a a' : Bytes) : Prop :=
  ¬ Forgery1 S st a a'

/-- No hash input the initiator computes from `a'` in act two collides with
the one from `a`. -/
def NoCollision2 (st : State S .initiator .act1) (a a' : Bytes) : Prop :=
  ¬ Collision2 S st a a'

/-- AEAD authenticity at act two, for these two acts. -/
def Authentic2 (st : State S .initiator .act1) (a a' : Bytes) : Prop :=
  ¬ Forgery2 S st a a'

/-- AEAD authenticity at act three, for these two acts. -/
def Authentic3 (st : State S .responder .act2) (a a' : Bytes) : Prop :=
  ¬ Forgery3 S st a a'

/-- AEAD authenticity at act four, for these two acts. -/
def Authentic4 (st : State S .initiator .act3) (a a' : Bytes) : Prop :=
  ¬ Forgery4 S st a a'

/-- Act one: with no collision and AEAD authenticity, a receiver that
accepts `a` rejects every other act. -/
theorem recvAct1_rejects {st : State S .responder .start} {a a' : Bytes}
    {s1 : State S .responder .act1} (h : recvAct1 S st a = some s1) (hne : a' ≠ a)
    (hC : NoCollision1 S st a a') (hA : Authentic1 S st a a') : recvAct1 S st a' = none := by
  match h' : recvAct1 S st a' with
  | none => rfl
  | some _ => exact ((recvAct1_altered S h h' hne).elim hC hA).elim

/-- Act two: with no collision and AEAD authenticity, a receiver that
accepts `a` rejects every other act. -/
theorem recvAct2_rejects {st : State S .initiator .act1} {a a' : Bytes}
    {s2 : State S .initiator .act2} (h : recvAct2 S st a = some s2) (hne : a' ≠ a)
    (hC : NoCollision2 S st a a') (hA : Authentic2 S st a a') : recvAct2 S st a' = none := by
  match h' : recvAct2 S st a' with
  | none => rfl
  | some _ => exact ((recvAct2_altered S h h' hne).elim hC hA).elim

/-- Act three: with AEAD authenticity, a receiver that accepts `a` rejects
every other act. -/
theorem recvAct3_rejects {st : State S .responder .act2} {a a' : Bytes}
    {s3 : State S .responder .act3} (h : recvAct3 S st a = some s3) (hne : a' ≠ a)
    (hA : Authentic3 S st a a') : recvAct3 S st a' = none := by
  match h' : recvAct3 S st a' with
  | none => rfl
  | some _ => exact (hA (recvAct3_altered S h h' hne)).elim

/-- Act four: with AEAD authenticity, a receiver that accepts `a` rejects
every other act. -/
theorem recvAct4_rejects {st : State S .initiator .act3} {a a' : Bytes}
    {s4 : State S .initiator .done} (h : recvAct4 S st a = some s4) (hne : a' ≠ a)
    (hA : Authentic4 S st a a') : recvAct4 S st a' = none := by
  match h' : recvAct4 S st a' with
  | none => rfl
  | some _ => exact (hA (recvAct4_altered S h h' hne)).elim

/-! ## Single bytes -/

/-- Setting one byte of an act to a different value changes the act. -/
theorem set_ne {a : Bytes} {j : Nat} {b : UInt8} (hj : j < a.length) (hb : b ≠ a[j]) :
    a.set j b ≠ a := by
  intro h
  apply hb
  have := congrArg (fun l : Bytes => l[j]?) h
  simp only [List.getElem?_set_self hj, List.getElem?_eq_getElem hj, Option.some.injEq] at this
  exact this

/-- An act whose version byte has been changed does not parse, so every
receiver rejects it with no hypothesis. -/
theorem alter_version {lens : List Nat} {a : Bytes} {fs : List Bytes} {b : UInt8}
    (h : parseAct S.version lens a = some fs) (hb : b ≠ S.version) :
    parseAct S.version lens (a.set 0 b) = none := by
  obtain ⟨rfl, -⟩ := build_of_parseAct h
  simp [buildAct, parseAct, hb]

end PqNoise
