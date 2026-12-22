import PqNoise.Cipher

/-!
# The symmetric state, the transcript hash, and act framing

`Sym` is `symmetricState` of `cipher.go`: the chaining key, the handshake
hash, and the cipher keyed by the latest temporary key. Its operations are
Noise's `MixHash`, `MixKey`, `MixKeyAndHash`, `EncryptAndHash`,
`DecryptAndHash` and `Split`, in the order and with the argument conventions
of the Go code.

`chain` is the handshake hash as a function of the byte strings absorbed:
`chain h [x₁, …, xₙ] = H(…H(H(h ‖ x₁) ‖ x₂)… ‖ xₙ)`. `chain_eq` is the
statement that a chain can only be equal for two different lists of absorbed
strings, with the same lengths, if two of the hash inputs collide.

`cut` and `parseAct` are the act framing: a version byte, then fields of
fixed lengths. `parseAct_build` and `build_of_parseAct` say framing and
parsing invert each other, so an act is determined by its fields.
-/

namespace PqNoise

variable (A : AeadOps) (H : HashOps)

/-- The Noise symmetric state. -/
structure Sym where
  /-- The chaining key. -/
  ck : Bytes
  /-- The handshake hash. -/
  h : Bytes
  /-- The cipher under the latest temporary key. -/
  c : Cipher

/-- Thirty-two zero bytes, the key before the first `MixKey`. -/
def zeros32 : Bytes := List.replicate 32 0

/-- `initializeSymmetric`: the hash and the chaining key are the hash of the
protocol name, and the key is zero. -/
def Sym.init (name : Bytes) : Sym :=
  { ck := H.hash name, h := H.hash name, c := ⟨zeros32, zeros32, 0⟩ }

/-- `mixHash`: `h = H(h ‖ data)`. -/
def Sym.mixHash (s : Sym) (data : Bytes) : Sym :=
  { s with h := H.hash (s.h ++ data) }

/-- `mixKey`: `ck, k = HKDF(ck, input)`, and the counter restarts. The salt
of the cipher is left as it is, as in the Go code. -/
def Sym.mixKey (s : Sym) (input : Bytes) : Sym :=
  { s with ck := (H.hkdf s.ck input).1, c := { s.c with key := (H.hkdf s.ck input).2, n := 0 } }

/-- `HKDF(salt, ikm)` with empty info and three 32-byte outputs, the form
Noise's `MixKeyAndHash` uses. Like `HashOps`, it carries no laws. -/
abbrev Hkdf3 := Bytes → Bytes → Bytes × Bytes × Bytes

/-- `mixKeyAndHash`: `ck, temp_h, temp_k = HKDF(ck, input)`, then `h` absorbs
`temp_h` and the key becomes `temp_k` with the counter restarted. This is how
the pre-shared key enters, as in the Go code. -/
def Sym.mixKeyAndHash (hkdf3 : Hkdf3) (s : Sym) (input : Bytes) : Sym :=
  { ck := (hkdf3 s.ck input).1, h := H.hash (s.h ++ (hkdf3 s.ck input).2.1),
    c := { s.c with key := (hkdf3 s.ck input).2.2, n := 0 } }

/-- `encryptAndHash`: encrypt with `h` as associated data, then absorb the
ciphertext. -/
def Sym.encryptAndHash (s : Sym) (pt : Bytes) : Bytes × Sym :=
  let ct := A.enc s.c.key s.c.n s.h pt
  (ct, { ck := s.ck, h := H.hash (s.h ++ ct), c := s.c.advance H })

/-- `decryptAndHash`: decrypt with `h` as associated data and absorb the
ciphertext only if the tag verifies. -/
def Sym.decryptAndHash (s : Sym) (ct : Bytes) : Option (Bytes × Sym) :=
  match A.dec s.c.key s.c.n s.h ct with
  | none => none
  | some pt => some (pt, { ck := s.ck, h := H.hash (s.h ++ ct), c := s.c.advance H })

/-- `split`: the two transport ciphers, initiator-to-responder first, each
salted with the final chaining key. -/
def Sym.split (s : Sym) : Cipher × Cipher :=
  (⟨(H.hkdf s.ck []).1, s.ck, 0⟩, ⟨(H.hkdf s.ck []).2, s.ck, 0⟩)

/-- What `encryptAndHash` produces, `decryptAndHash` accepts, and the two
end in the same state. -/
theorem Sym.decrypt_encrypt (A : AEAD) (hA : A.Correct) (s : Sym) (pt : Bytes) :
    s.decryptAndHash A.toAeadOps H (s.encryptAndHash A.toAeadOps H pt).1 =
      some (pt, (s.encryptAndHash A.toAeadOps H pt).2) := by
  simp [Sym.decryptAndHash, Sym.encryptAndHash, hA _ _ _ _]

/-- The ciphertext `encryptAndHash` produces has the tag's extra length. -/
theorem Sym.encrypt_length (A : AEAD) (s : Sym) (pt : Bytes) :
    (s.encryptAndHash A.toAeadOps H pt).1.length = pt.length + macSize := by
  simp [Sym.encryptAndHash, A.enc_length]

/-- A successful `decryptAndHash` absorbs the ciphertext. -/
theorem Sym.decrypt_h {s s' : Sym} {ct pt : Bytes}
    (h : s.decryptAndHash A H ct = some (pt, s')) :
    s'.h = H.hash (s.h ++ ct) ∧ s'.ck = s.ck ∧ s'.c = s.c.advance H ∧
      A.dec s.c.key s.c.n s.h ct = some pt := by
  simp only [Sym.decryptAndHash] at h
  split at h
  · contradiction
  · rename_i pt' hd
    simp only [Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨rfl, rfl, rfl, hd⟩

/-! ## The hash chain -/

/-- The handshake hash after absorbing each string in turn. -/
def chain (h : Bytes) (xs : List Bytes) : Bytes :=
  xs.foldl (fun h x => H.hash (h ++ x)) h

/-- The inputs the hash is applied to along a chain. -/
def chainInputs : Bytes → List Bytes → List Bytes
  | _, [] => []
  | h, x :: xs => (h ++ x) :: chainInputs (H.hash (h ++ x)) xs

@[simp] theorem chain_nil (h : Bytes) : chain H h [] = h := rfl

@[simp] theorem chain_cons (h x : Bytes) (xs : List Bytes) :
    chain H h (x :: xs) = chain H (H.hash (h ++ x)) xs := rfl

theorem chain_append (h : Bytes) (xs ys : List Bytes) :
    chain H h (xs ++ ys) = chain H (chain H h xs) ys := by
  simp [chain, List.foldl_append]

/-- Two lists of byte strings with the same lengths, position by position. -/
def SameLengths : List Bytes → List Bytes → Prop
  | [], [] => True
  | x :: xs, y :: ys => x.length = y.length ∧ SameLengths xs ys
  | _, _ => False

/-- **A chain binds what it absorbed.** If two chains of strings with the
same lengths end in the same hash, then they started from the same hash and
absorbed the same strings, or two of their hash inputs, one from each,
collide. -/
theorem chain_eq : ∀ (xs ys : List Bytes) (h h' : Bytes),
    SameLengths xs ys → chain H h xs = chain H h' ys →
    (h = h' ∧ xs = ys) ∨
      ∃ u ∈ chainInputs H h xs, ∃ v ∈ chainInputs H h' ys, Collides H u v
  | [], [], h, h', _, he => Or.inl ⟨he, rfl⟩
  | x :: xs, y :: ys, h, h', ⟨hl, hs⟩, he => by
    simp only [chain_cons] at he
    rcases chain_eq xs ys _ _ hs he with ⟨hh, rfl⟩ | ⟨u, hu, v, hv, hc⟩
    · by_cases hin : h ++ x = h' ++ y
      · obtain ⟨rfl, rfl⟩ := List.append_inj' hin hl
        exact Or.inl ⟨rfl, rfl⟩
      · exact Or.inr ⟨h ++ x, by simp [chainInputs], h' ++ y, by simp [chainInputs],
          hin, hh⟩
    · exact Or.inr ⟨u, by simp [chainInputs, hu], v, by simp [chainInputs, hv], hc⟩
  | [], _ :: _, _, _, hs, _ => absurd hs (by simp [SameLengths])
  | _ :: _, [], _, _, hs, _ => absurd hs (by simp [SameLengths])

/-! ## Act framing -/

/-- Cut a byte string into fields of the given lengths. -/
def cut : List Nat → Bytes → List Bytes
  | [], _ => []
  | n :: ns, b => b.take n :: cut ns (b.drop n)

/-- The fields have the given lengths. -/
def HasLengths : List Bytes → List Nat → Prop
  | [], [] => True
  | x :: xs, n :: ns => x.length = n ∧ HasLengths xs ns
  | _, _ => False

/-- Parse an act: its first byte must be `version` and the rest must be
exactly as long as the fields, which are then cut out. -/
def parseAct (version : UInt8) (lens : List Nat) (act : Bytes) : Option (List Bytes) :=
  match act with
  | [] => none
  | v :: rest => if v = version ∧ rest.length = lens.sum then some (cut lens rest) else none

/-- Frame fields as an act. -/
def buildAct (version : UInt8) (fields : List Bytes) : Bytes :=
  version :: fields.flatten

theorem cut_flatten : ∀ (lens : List Nat) (fs : List Bytes),
    HasLengths fs lens → cut lens fs.flatten = fs
  | [], [], _ => rfl
  | n :: ns, f :: fs, ⟨hl, hs⟩ => by
    simp only [cut, List.flatten_cons, List.take_left' hl, List.drop_left' hl,
      cut_flatten ns fs hs]
  | [], _ :: _, h => absurd h (by simp [HasLengths])
  | _ :: _, [], h => absurd h (by simp [HasLengths])

theorem flatten_length : ∀ (lens : List Nat) (fs : List Bytes),
    HasLengths fs lens → fs.flatten.length = lens.sum
  | [], [], _ => rfl
  | n :: ns, f :: fs, ⟨hl, hs⟩ => by
    simp [hl, flatten_length ns fs hs]
  | [], _ :: _, h => absurd h (by simp [HasLengths])
  | _ :: _, [], h => absurd h (by simp [HasLengths])

theorem flatten_cut : ∀ (lens : List Nat) (b : Bytes),
    b.length = lens.sum → (cut lens b).flatten = b
  | [], b, h => by simp_all [cut]
  | n :: ns, b, h => by
    simp only [cut, List.flatten_cons]
    rw [flatten_cut ns (b.drop n) (by simp at h ⊢; omega), List.take_append_drop]

theorem cut_lengths : ∀ (lens : List Nat) (b : Bytes),
    b.length = lens.sum → HasLengths (cut lens b) lens
  | [], _, _ => trivial
  | n :: ns, b, h => by
    simp only [List.sum_cons] at h
    exact ⟨by simp; omega, cut_lengths ns (b.drop n) (by simp; omega)⟩

/-- Parsing a framed act gives its fields back. -/
theorem parseAct_build (version : UInt8) (lens : List Nat) (fs : List Bytes)
    (h : HasLengths fs lens) :
    parseAct version lens (buildAct version fs) = some fs := by
  simp [parseAct, buildAct, flatten_length lens fs h, cut_flatten lens fs h]

/-- An act that parses is the framing of its fields, and they have the
lengths asked for. -/
theorem build_of_parseAct {version : UInt8} {lens : List Nat} {act : Bytes}
    {fs : List Bytes} (h : parseAct version lens act = some fs) :
    act = buildAct version fs ∧ HasLengths fs lens := by
  match act, h with
  | v :: rest, h =>
    simp only [parseAct] at h
    split at h
    · rename_i hc
      simp only [Option.some.injEq] at h
      subst h
      exact ⟨by simp [buildAct, hc.1, flatten_cut lens rest hc.2],
        cut_lengths lens rest hc.2⟩
    · contradiction

/-- An act whose first byte is not the version is rejected. -/
theorem parseAct_version {version : UInt8} {lens : List Nat} {v : UInt8}
    {rest : Bytes} (hv : v ≠ version) : parseAct version lens (v :: rest) = none := by
  simp [parseAct, hv]

/-- Fields with the same lengths as each other. -/
theorem sameLengths_of : ∀ {xs ys : List Bytes} {lens : List Nat},
    HasLengths xs lens → HasLengths ys lens → SameLengths xs ys
  | [], [], [], _, _ => trivial
  | _ :: _, _ :: _, _ :: _, ⟨h1, h2⟩, ⟨h3, h4⟩ => ⟨h1.trans h3.symm, sameLengths_of h2 h4⟩
  | [], _ :: _, _, h, h' => by cases ‹List Nat› <;> simp_all [HasLengths]
  | _ :: _, [], _, h, h' => by cases ‹List Nat› <;> simp_all [HasLengths]

theorem sameLengths_append : ∀ {xs ys xs' ys' : List Bytes},
    SameLengths xs ys → SameLengths xs' ys' → SameLengths (xs ++ xs') (ys ++ ys')
  | [], [], _, _, _, h => h
  | _ :: _, _ :: _, _, _, ⟨h1, h2⟩, h => ⟨h1, sameLengths_append h2 h⟩
  | [], _ :: _, _, _, h, _ => absurd h (by simp [SameLengths])
  | _ :: _, [], _, _, h, _ => absurd h (by simp [SameLengths])

theorem sameLengths_refl : ∀ (xs : List Bytes), SameLengths xs xs
  | [] => trivial
  | _ :: xs => ⟨rfl, sameLengths_refl xs⟩

end PqNoise
