import PqNoise.Correctness

/-!
# Transcript agreement

The handshake hash is a function of the bytes on the wire and the
pre-shared key. `transcript` computes it from the responder's transport id
and the four acts alone: the hash of the protocol name, then the chain over
the prologue, the value `mixKeyAndHash` absorbs for the transport id
(`pskHash`), and every field of every act after its version byte, in order.
The responder's static key is no longer absorbed at the start: it is a field
of act two, encrypted, and the transcript absorbs that ciphertext.

* `recv*_h` and `gen*_h`: after any act an end sends, and after any act it
  accepts, honest or not, its handshake hash is the previous one chained over
  that act's fields, with `pskHash` in front of act one's.
* `handshake_transcript`: in an honest run both ends' final handshake hash is
  `transcript` of the transport id and the four acts that were sent, and the
  initiator ends with the responder's real static key, or two named inputs
  of the transport id hash collide. No hypothesis is needed.
* `handshake_transcript_peers`: under the hypotheses of `handshake_agrees`,
  the same transcript on both ends, the initiator ending with the responder's
  real key, and the responder ending with the key the initiator claimed in
  act three, which is the initiator's real key.
* `transcript_binds`: two lists of four well-formed acts with the same
  transcript are equal, or two of their hash inputs collide. Each collision
  named is between an input of one chain and an input of the other, so it is
  an event about these two transcripts, not a statement that SHA-256 has
  collisions somewhere.
* `transcript_version`: the version bytes are not absorbed. This is as in
  BOLT 8, and harmless there and here because every reader rejects a version
  other than its own before hashing anything, but it does mean the final hash
  is a function of every byte except the four version bytes.

Nothing here, apart from `handshake_transcript_peers`, needs a law of the
hash, the AEAD or the KEM beyond the sizes that make acts parse.
-/

namespace PqNoise

variable (S : Suite)

/-- The fields of four acts, each cut by its act's lengths after the version
byte. -/
def actFields : List Bytes → List Bytes
  | [a1, a2, a3, a4] =>
    cut (lens1 S) a1.tail ++ cut (lens2 S) a2.tail ++ cut (lens3 S) a3.tail ++
      cut (lens4 S) a4.tail
  | _ => []

/-- What `mixKeyAndHash` absorbs into the handshake hash for the pre-shared
key `id` under the chaining key `ck`: the second output of the HKDF. -/
def pskHash (ck id : Bytes) : Bytes := (S.hkdf3 ck id).2.1

/-- The handshake hash as a function of the responder's transport id and the
four acts. -/
def transcript (id : Bytes) (acts : List Bytes) : Bytes :=
  chain S.H (S.H.hash S.name) ([prologue, pskHash S (S.H.hash S.name) id] ++ actFields S acts)

/-- Four acts that each parse as their act. -/
def WellFormed : List Bytes → Prop
  | [a1, a2, a3, a4] =>
    (∃ f, parseAct S.version (lens1 S) a1 = some f) ∧
    (∃ f, parseAct S.version (lens2 S) a2 = some f) ∧
    (∃ f, parseAct S.version (lens3 S) a3 = some f) ∧
    (∃ f, parseAct S.version (lens4 S) a4 = some f)
  | _ => False

theorem startSym_h : (startSym S).h = chain S.H (S.H.hash S.name) [prologue] := rfl

theorem startSym_ck : (startSym S).ck = S.H.hash S.name := rfl

theorem cut_tail_build {lens : List Nat} {fs : List Bytes} (h : HasLengths fs lens) :
    cut lens (buildAct S.version fs).tail = fs := by
  simp [buildAct, cut_flatten lens fs h]

/-- Accepting act one chains `pskHash` and then its fields. -/
theorem recvAct1_h {st : State S .responder .start} {a : Bytes}
    {st' : State S .responder .act1} (h : recvAct1 S st a = some st') :
    ∃ fs, parseAct S.version (lens1 S) a = some fs ∧
      st'.sym.h = chain S.H st.sym.h (pskHash S st.sym.ck st.id :: fs) := by
  simp only [recvAct1] at h
  split at h
  · rename_i r e c hp
    split at h
    · contradiction
    · rename_i pt sym hd
      split at h
      · contradiction
      · simp only [Option.some.injEq] at h
        subst h
        refine ⟨_, hp, ?_⟩
        rw [(Sym.decrypt_h _ _ hd).1]
        rfl
  · contradiction

/-- Accepting act two chains its fields. -/
theorem recvAct2_h {st : State S .initiator .act1} {a : Bytes}
    {st' : State S .initiator .act2} (h : recvAct2 S st a = some st') :
    ∃ fs, parseAct S.version (lens2 S) a = some fs ∧ st'.sym.h = chain S.H st.sym.h fs := by
  simp only [recvAct2] at h
  split at h
  · rename_i ct c t hp
    split at h
    · contradiction
    · split at h
      · contradiction
      · rename_i spk sym1 hd1
        split at h
        · contradiction
        · rename_i pt sym2 hd2
          split at h
          · split at h
            · contradiction
            · simp only [Option.some.injEq] at h
              subst h
              refine ⟨_, hp, ?_⟩
              rw [(Sym.decrypt_h _ _ hd2).1, (Sym.decrypt_h _ _ hd1).1]
              rfl
          · contradiction
  · contradiction

/-- **The transport id check.** Whatever act two the initiator accepts, the
static key it ends with is parsed from bytes whose transport id is the one
the initiator was built with. -/
theorem recvAct2_id {st : State S .initiator .act1} {a : Bytes}
    {st' : State S .initiator .act2} (h : recvAct2 S st a = some st') :
    ∃ spk, transportId S spk = st.id ∧ S.K.parsePk spk = some st'.rs ∧ st'.s = st.s := by
  simp only [recvAct2] at h
  split at h
  · split at h
    · contradiction
    · split at h
      · contradiction
      · rename_i spk sym1 hd1
        split at h
        · contradiction
        · split at h
          · rename_i hid
            split at h
            · contradiction
            · rename_i rs hp
              simp only [Option.some.injEq] at h
              subst h
              exact ⟨spk, hid, hp, rfl⟩
          · contradiction
  · contradiction

/-- Accepting act three chains its fields. -/
theorem recvAct3_h {st : State S .responder .act2} {a : Bytes}
    {st' : State S .responder .act3} (h : recvAct3 S st a = some st') :
    ∃ fs, parseAct S.version (lens3 S) a = some fs ∧ st'.sym.h = chain S.H st.sym.h fs := by
  simp only [recvAct3] at h
  split at h
  · rename_i c1 c2 t hp
    split at h
    · contradiction
    · rename_i ct sym1 hd1
      split at h
      · contradiction
      · split at h
        · contradiction
        · rename_i spk sym2 hd2
          split at h
          · contradiction
          · rename_i pt sym3 hd3
            split at h
            · contradiction
            · simp only [Option.some.injEq] at h
              subst h
              refine ⟨_, hp, ?_⟩
              rw [(Sym.decrypt_h _ _ hd3).1, (Sym.decrypt_h _ _ hd2).1]
              simp only [Sym.mixKey]
              rw [(Sym.decrypt_h _ _ hd1).1]
              rfl
  · contradiction

/-- Accepting act four chains its fields into the final hash, and keeps the
responder's key. -/
theorem recvAct4_h {st : State S .initiator .act3} {a : Bytes}
    {st' : State S .initiator .done} (h : recvAct4 S st a = some st') :
    ∃ fs, parseAct S.version (lens4 S) a = some fs ∧ st'.tr.h = chain S.H st.sym.h fs ∧
      st'.rs = st.rs := by
  simp only [recvAct4] at h
  split at h
  · rename_i c t hp
    split at h
    · contradiction
    · rename_i ct sym1 hd1
      split at h
      · contradiction
      · split at h
        · contradiction
        · rename_i pt sym2 hd2
          simp only [Option.some.injEq] at h
          subst h
          refine ⟨_, hp, ?_, rfl⟩
          show sym2.h = _
          rw [(Sym.decrypt_h _ _ hd2).1]
          simp only [Sym.mixKey]
          rw [(Sym.decrypt_h _ _ hd1).1]
          rfl
  · contradiction

/-- Sending act one chains `pskHash` and then its fields, and keeps the
transport id. -/
theorem genAct1_h {st : State S .initiator .start} {n eK a : Bytes}
    {st' : State S .initiator .act1} (h : genAct1 S st n eK = some (a, st')) :
    ∃ fs, a = buildAct S.version fs ∧ HasLengths fs (lens1 S) ∧
      st'.sym.h = chain S.H st.sym.h (pskHash S st.sym.ck st.id :: fs) ∧ st'.id = st.id := by
  simp only [genAct1] at h
  split at h
  · rename_i hn
    split at h
    · contradiction
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      refine ⟨_, rfl, ⟨hn, S.K.pkBytes_length _, ?_, trivial⟩, rfl, rfl⟩
      rw [Sym.encrypt_length]; rfl
  · contradiction

/-- Sending act two chains its fields. -/
theorem genAct2_h {st : State S .responder .act1} {e2 a : Bytes}
    {st' : State S .responder .act2} (h : genAct2 S st e2 = some (a, st')) :
    ∃ fs, a = buildAct S.version fs ∧ HasLengths fs (lens2 S) ∧
      st'.sym.h = chain S.H st.sym.h fs := by
  simp only [genAct2] at h
  split at h
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    refine ⟨_, rfl, ⟨S.K.encaps_ct _ _ _ _ he, ?_, ?_, trivial⟩, rfl⟩
    · rw [Sym.encrypt_length, S.K.pkBytes_length]
    · rw [Sym.encrypt_length]; rfl

/-- Sending act three chains its fields, and keeps the responder's key. -/
theorem genAct3_h {st : State S .initiator .act2} {e3 a : Bytes}
    {st' : State S .initiator .act3} (h : genAct3 S st e3 = some (a, st')) :
    ∃ fs, a = buildAct S.version fs ∧ HasLengths fs (lens3 S) ∧
      st'.sym.h = chain S.H st.sym.h fs ∧ st'.rs = st.rs := by
  simp only [genAct3] at h
  split at h
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    refine ⟨_, rfl, ⟨?_, ?_, ?_, trivial⟩, rfl, rfl⟩
    · rw [Sym.encrypt_length, S.K.encaps_ct _ _ _ _ he]
    · rw [Sym.encrypt_length, S.K.pkBytes_length]
    · rw [Sym.encrypt_length]; rfl

/-- Sending act four chains its fields into the final hash. -/
theorem genAct4_h {st : State S .responder .act3} {e4 a : Bytes}
    {st' : State S .responder .done} (h : genAct4 S st e4 = some (a, st')) :
    ∃ fs, a = buildAct S.version fs ∧ HasLengths fs (lens4 S) ∧
      st'.tr.h = chain S.H st.sym.h fs := by
  simp only [genAct4] at h
  split at h
  · contradiction
  · rename_i ct ss he
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    refine ⟨_, rfl, ⟨?_, ?_, trivial⟩, rfl⟩
    · rw [Sym.encrypt_length, S.K.encaps_ct _ _ _ _ he]
    · rw [Sym.encrypt_length]; rfl

/-- The fields of an act that parses are recovered by `cut` on its tail. -/
theorem cut_tail_of_parse {lens : List Nat} {a : Bytes} {fs : List Bytes}
    (h : parseAct S.version lens a = some fs) : cut lens a.tail = fs := by
  obtain ⟨rfl, hl⟩ := build_of_parseAct h
  exact cut_tail_build S hl

/-- A key parsed from bytes with the transport id of `pk` is `pk`, or the two
inputs of the transport id hash collide. -/
theorem peer_of_id {b : Bytes} {rs pk : S.K.PublicKey} (hp : S.K.parsePk b = some rs)
    (hid : transportId S b = transportId S (S.K.pkBytes pk)) :
    rs = pk ∨ Collides S.H (idInput S b) (idInput S (S.K.pkBytes pk)) := by
  by_cases hb : b = S.K.pkBytes pk
  · subst hb
    rw [S.K.parsePk_pkBytes] at hp
    exact Or.inl (Option.some.inj hp).symm
  · exact Or.inr ⟨fun he => hb (by simpa [idInput] using he), hid⟩

/-- **Transcript agreement.** In an honest run, both ends' final handshake
hash is `transcript` of the responder's transport id and the four acts sent,
the acts are well formed, and the initiator ends with the responder's static
key unless two inputs of the transport id hash collide. -/
theorem handshake_transcript (si sr : KeyPair S.K) (σ : Seeds)
    {i : State S .initiator .done} {r : State S .responder .done} {acts : List Bytes}
    (h : handshake S si sr σ = some (i, r, acts)) :
    i.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk)) acts ∧
      r.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk)) acts ∧ WellFormed S acts ∧
      (i.rs = sr.pk ∨
        ∃ b, Collides S.H (idInput S b) (idInput S (S.K.pkBytes sr.pk))) := by
  simp only [handshake, Option.bind_eq_bind] at h
  -- Peel the run one step at a time.
  match g1 : genAct1 S (initiator S si (transportId S (S.K.pkBytes sr.pk))) σ.nonce σ.eKey, h with
  | some (a1, i1), h =>
    simp only [Option.bind_some] at h
    match hr1 : recvAct1 S (responder S sr) a1, h with
    | some r1, h =>
      simp only [Option.bind_some] at h
      match g2 : genAct2 S r1 σ.e2, h with
      | some (a2, r2), h =>
        simp only [Option.bind_some] at h
        match hi2 : recvAct2 S i1 a2, h with
        | some i2, h =>
          simp only [Option.bind_some] at h
          match g3 : genAct3 S i2 σ.e3, h with
          | some (a3, i3), h =>
            simp only [Option.bind_some] at h
            match hr3 : recvAct3 S r2 a3, h with
            | some r3, h =>
              simp only [Option.bind_some] at h
              match g4 : genAct4 S r3 σ.e4, h with
              | some (a4, r4), h =>
                simp only [Option.bind_some] at h
                match hi4 : recvAct4 S i3 a4, h with
                | some i4, h =>
                  simp only [Option.bind_some, Option.pure_def, Option.some.injEq,
                    Prod.mk.injEq] at h
                  obtain ⟨rfl, rfl, rfl⟩ := h
                  obtain ⟨f1, rfl, l1, hg1, hid1⟩ := genAct1_h S g1
                  obtain ⟨f1', p1, hh1⟩ := recvAct1_h S hr1
                  obtain ⟨f2, rfl, l2, hg2⟩ := genAct2_h S g2
                  obtain ⟨f2', p2, hh2⟩ := recvAct2_h S hi2
                  obtain ⟨f3, rfl, l3, hg3, hrs3⟩ := genAct3_h S g3
                  obtain ⟨f3', p3, hh3⟩ := recvAct3_h S hr3
                  obtain ⟨f4, rfl, l4, hg4⟩ := genAct4_h S g4
                  obtain ⟨f4', p4, hh4, hrs4⟩ := recvAct4_h S hi4
                  rw [parseAct_build _ _ _ l1, Option.some.injEq] at p1
                  rw [parseAct_build _ _ _ l2, Option.some.injEq] at p2
                  rw [parseAct_build _ _ _ l3, Option.some.injEq] at p3
                  rw [parseAct_build _ _ _ l4, Option.some.injEq] at p4
                  subst p1 p2 p3 p4
                  have hf : actFields S [buildAct S.version f1, buildAct S.version f2,
                      buildAct S.version f3, buildAct S.version f4] = f1 ++ f2 ++ f3 ++ f4 := by
                    simp only [actFields, cut_tail_build S l1, cut_tail_build S l2,
                      cut_tail_build S l3, cut_tail_build S l4]
                  have hi : i4.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk))
                      [buildAct S.version f1, buildAct S.version f2, buildAct S.version f3,
                        buildAct S.version f4] := by
                    rw [transcript, hf, hh4, hg3, hh2, hg1]
                    simp only [initiator, startSym_h, startSym_ck, ← chain_append,
                      List.append_assoc]
                    rfl
                  have hr : r4.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk))
                      [buildAct S.version f1, buildAct S.version f2, buildAct S.version f3,
                        buildAct S.version f4] := by
                    rw [transcript, hf, hg4, hh3, hg2, hh1]
                    simp only [responder, startSym_h, startSym_ck, ← chain_append,
                      List.append_assoc]
                    rfl
                  obtain ⟨spk, hid, hp, -⟩ := recvAct2_id S hi2
                  rw [hid1] at hid
                  refine ⟨hi, hr, ⟨⟨_, parseAct_build _ _ _ l1⟩, ⟨_, parseAct_build _ _ _ l2⟩,
                    ⟨_, parseAct_build _ _ _ l3⟩, ⟨_, parseAct_build _ _ _ l4⟩⟩, ?_⟩
                  rw [hrs4, hrs3]
                  exact (peer_of_id S hp hid).imp_right fun hc => ⟨spk, hc⟩
                | none, h => simp at h
              | none, h => simp at h
            | none, h => simp at h
          | none, h => simp at h
        | none, h => simp at h
      | none, h => simp at h
    | none, h => simp at h
  | none, h => simp at h

/-- **Transcript agreement with both peers.** Under the hypotheses of
`handshake_agrees`, the run completes, both ends' final hash is the
transcript of the transport id and the acts, the initiator ends with the
responder's real static key, and the responder ends with the key the
initiator claimed in act three, which is the initiator's real key. -/
theorem handshake_transcript_peers (hA : S.A.Correct) (si sr : KeyPair S.K) (σ : Seeds)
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
      i.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk)) acts ∧
      r.tr.h = transcript S (transportId S (S.K.pkBytes sr.pk)) acts ∧
      i.rs = sr.pk ∧ r.rsClaimed = si.pk := by
  obtain ⟨i, r, acts, h, -, -, -, hrc, hirs⟩ :=
    handshake_agrees S hA si sr σ hn hE h2 h3 h4 rt2 rt3 rt4
  obtain ⟨hi, hr, -, -⟩ := handshake_transcript S si sr σ h
  exact ⟨i, r, acts, h, hi, hr, hirs, hrc⟩

/-- The fields of well-formed acts have the lengths of their acts. -/
theorem actFields_lengths {acts acts' : List Bytes} (h : WellFormed S acts)
    (h' : WellFormed S acts') : SameLengths (actFields S acts) (actFields S acts') := by
  match acts, acts', h, h' with
  | [a1, a2, a3, a4], [b1, b2, b3, b4],
      ⟨⟨f1, p1⟩, ⟨f2, p2⟩, ⟨f3, p3⟩, ⟨f4, p4⟩⟩, ⟨⟨g1, q1⟩, ⟨g2, q2⟩, ⟨g3, q3⟩, ⟨g4, q4⟩⟩ =>
    simp only [actFields, cut_tail_of_parse S p1, cut_tail_of_parse S p2,
      cut_tail_of_parse S p3, cut_tail_of_parse S p4, cut_tail_of_parse S q1,
      cut_tail_of_parse S q2, cut_tail_of_parse S q3, cut_tail_of_parse S q4]
    exact sameLengths_append (sameLengths_append (sameLengths_append
      (sameLengths_of (build_of_parseAct p1).2 (build_of_parseAct q1).2)
      (sameLengths_of (build_of_parseAct p2).2 (build_of_parseAct q2).2))
      (sameLengths_of (build_of_parseAct p3).2 (build_of_parseAct q3).2))
      (sameLengths_of (build_of_parseAct p4).2 (build_of_parseAct q4).2)

/-- Two field lists with the same lengths have the same number of bytes. -/
theorem hasLengths_length : ∀ {x y : List Bytes} {l : List Nat},
    HasLengths x l → HasLengths y l → x.length = y.length
  | [], [], [], _, _ => rfl
  | _ :: xs, _ :: ys, _ :: _, ⟨_, h1⟩, ⟨_, h2⟩ => by
    simp [hasLengths_length h1 h2]
  | [], _ :: _, l, h, h' => by cases l <;> simp_all [HasLengths]
  | _ :: _, [], l, h, h' => by cases l <;> simp_all [HasLengths]

/-- Well-formed acts are determined by their fields. -/
theorem acts_eq_of_fields {acts acts' : List Bytes} (h : WellFormed S acts)
    (h' : WellFormed S acts') (hf : actFields S acts = actFields S acts') : acts = acts' := by
  match acts, acts', h, h' with
  | [a1, a2, a3, a4], [b1, b2, b3, b4],
      ⟨⟨f1, p1⟩, ⟨f2, p2⟩, ⟨f3, p3⟩, ⟨f4, p4⟩⟩, ⟨⟨g1, q1⟩, ⟨g2, q2⟩, ⟨g3, q3⟩, ⟨g4, q4⟩⟩ =>
    simp only [actFields, cut_tail_of_parse S p1, cut_tail_of_parse S p2,
      cut_tail_of_parse S p3, cut_tail_of_parse S p4, cut_tail_of_parse S q1,
      cut_tail_of_parse S q2, cut_tail_of_parse S q3, cut_tail_of_parse S q4] at hf
    obtain ⟨rfl, l1⟩ := build_of_parseAct p1
    obtain ⟨rfl, l2⟩ := build_of_parseAct p2
    obtain ⟨rfl, l3⟩ := build_of_parseAct p3
    obtain ⟨rfl, l4⟩ := build_of_parseAct p4
    obtain ⟨rfl, m1⟩ := build_of_parseAct q1
    obtain ⟨rfl, m2⟩ := build_of_parseAct q2
    obtain ⟨rfl, m3⟩ := build_of_parseAct q3
    obtain ⟨rfl, m4⟩ := build_of_parseAct q4
    have len := @hasLengths_length
    obtain ⟨hf, e4⟩ := List.append_inj hf (by
      simp only [List.length_append, len l1 m1, len l2 m2, len l3 m3])
    obtain ⟨hf, e3⟩ := List.append_inj hf (by
      simp only [List.length_append, len l1 m1, len l2 m2])
    obtain ⟨e1, e2⟩ := List.append_inj hf (len l1 m1)
    subst e1 e2 e3 e4
    rfl

/-- **The transcript binds the acts.** Two lists of four well-formed acts
with the same transcript are equal, or a hash input of one transcript
collides with a hash input of the other. -/
theorem transcript_binds (id : Bytes) {acts acts' : List Bytes}
    (h : WellFormed S acts) (h' : WellFormed S acts')
    (he : transcript S id acts = transcript S id acts') :
    acts = acts' ∨
      ∃ u ∈ chainInputs S.H (S.H.hash S.name)
          ([prologue, pskHash S (S.H.hash S.name) id] ++ actFields S acts),
      ∃ v ∈ chainInputs S.H (S.H.hash S.name)
          ([prologue, pskHash S (S.H.hash S.name) id] ++ actFields S acts'),
        Collides S.H u v := by
  rcases chain_eq S.H _ _ _ _
      (sameLengths_append (sameLengths_refl _) (actFields_lengths S h h')) he with
    ⟨-, hf⟩ | hc
  · exact Or.inl (acts_eq_of_fields S h h' (List.append_cancel_left hf))
  · exact Or.inr hc

/-- **The version bytes are not absorbed.** Changing the first byte of any
act leaves the transcript as it was. -/
theorem transcript_version (id : Bytes) (v1 v2 v3 v4 w1 w2 w3 w4 : UInt8)
    (t1 t2 t3 t4 : Bytes) :
    transcript S id [v1 :: t1, v2 :: t2, v3 :: t3, v4 :: t4] =
      transcript S id [w1 :: t1, w2 :: t2, w3 :: t3, w4 :: t4] := rfl

end PqNoise
