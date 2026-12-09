import PqNoise.Prims

/-!
# The cipher state and its nonce and rotation schedule

`Cipher` is `cipherState` of `cipher.go`: a key, the salt used to rotate it,
and a nonce counter. Every encryption and every decryption uses the current
counter and then advances it; when the counter reaches 1000 the key and salt
are replaced by the two halves of `HKDF(salt, key)` and the counter restarts
at zero. The same type serves the handshake, where the salt is never used,
and the transport, where it is the chaining key from the split.

The theorems give the schedule in closed form. After `m` operations on a
cipher whose counter starts at zero, the key is the one obtained by
`m / 1000` rotations and the counter is `m % 1000`. From that:

* `nonce_lt` the counter is always below 1000;
* `nonce_ne` two different operations under the same key epoch use different
  counters;
* `advance_rotates` the key changes after exactly the operations whose count
  is a multiple of 1000, and `advance_keeps_key` at no other;
* `message_ops` message `i` of a transport direction uses operations `2i`
  and `2i + 1`, so one key covers 500 messages.

"The same key" here means the same epoch, the number of rotations performed.
Two epochs whose keys happen to be equal bytes, which would take a cycle in
HKDF, are not excluded; nothing here says anything about HKDF's outputs.
-/

namespace PqNoise

/-- The number of operations under one key, as BOLT 8 fixes it. -/
def rotationInterval : Nat := 1000

/-- One direction of the AEAD with its counter. -/
structure Cipher where
  /-- The current key. -/
  key : Bytes
  /-- The chaining key used when the key is rotated. -/
  salt : Bytes
  /-- The number of operations performed under the current key. -/
  n : Nat
  deriving DecidableEq

variable (H : HashOps)

/-- `rotateKey`: the salt and key become the two halves of
`HKDF(salt, key)`, and the counter restarts. -/
def Cipher.rotate (c : Cipher) : Cipher :=
  { key := (H.hkdf c.salt c.key).2, salt := (H.hkdf c.salt c.key).1, n := 0 }

/-- `advance`: count one operation and rotate when the count reaches the
interval. -/
def Cipher.advance (c : Cipher) : Cipher :=
  if c.n + 1 = rotationInterval then c.rotate H else { c with n := c.n + 1 }

/-- `encrypt`: seal under the current key and counter, then advance. -/
def Cipher.encrypt (A : AeadOps) (c : Cipher) (ad pt : Bytes) : Bytes × Cipher :=
  (A.enc c.key c.n ad pt, c.advance H)

/-- `decrypt`: open under the current key and counter, then advance whether
or not the tag verified, as the Go code does. -/
def Cipher.decrypt (A : AeadOps) (c : Cipher) (ad ct : Bytes) : Option Bytes × Cipher :=
  (A.dec c.key c.n ad ct, c.advance H)

/-- `m` operations. -/
def Cipher.advanceN : Nat → Cipher → Cipher
  | 0, c => c
  | m + 1, c => (Cipher.advanceN m c).advance H

/-- `j` rotations. -/
def Cipher.rotateN : Nat → Cipher → Cipher
  | 0, c => c
  | j + 1, c => (Cipher.rotateN j c).rotate H

/-- Rotation does not read the counter. -/
@[simp] theorem Cipher.rotate_with_n (c : Cipher) (m : Nat) :
    ({ c with n := m } : Cipher).rotate H = c.rotate H := rfl

/-- **The schedule in closed form.** After `m` operations on a cipher whose
counter is zero, the key and salt are those of `m / 1000` rotations and the
counter is `m % 1000`. -/
theorem Cipher.advanceN_eq (c : Cipher) (hc : c.n = 0) :
    ∀ m, Cipher.advanceN H m c =
      { Cipher.rotateN H (m / rotationInterval) c with n := m % rotationInterval } := by
  intro m
  induction m with
  | zero =>
    cases c
    simp_all [Cipher.advanceN, Cipher.rotateN, rotationInterval]
  | succ m ih =>
    rw [Cipher.advanceN, ih, Cipher.advance]
    split
    · rename_i h
      have h1 : (m + 1) / rotationInterval = m / rotationInterval + 1 := by
        simp only [rotationInterval] at h ⊢; omega
      have h2 : (m + 1) % rotationInterval = 0 := by
        simp only [rotationInterval] at h ⊢; omega
      rw [h1, h2, Cipher.rotateN]
      rfl
    · rename_i h
      have h1 : (m + 1) / rotationInterval = m / rotationInterval := by
        simp only [rotationInterval] at h ⊢; omega
      have h2 : (m + 1) % rotationInterval = m % rotationInterval + 1 := by
        simp only [rotationInterval] at h ⊢; omega
      rw [h1, h2]

/-- The counter is always below the interval. -/
theorem Cipher.nonce_lt (c : Cipher) (hc : c.n = 0) (m : Nat) :
    (Cipher.advanceN H m c).n < rotationInterval := by
  rw [Cipher.advanceN_eq H c hc]
  simp [rotationInterval]
  omega

/-- The key epoch of operation `m`: the number of rotations before it. -/
def epoch (m : Nat) : Nat := m / rotationInterval

/-- Operation `m` uses the key of epoch `m / 1000` and counter `m % 1000`. -/
theorem Cipher.op_uses (c : Cipher) (hc : c.n = 0) (m : Nat) :
    (Cipher.advanceN H m c).key = (Cipher.rotateN H (epoch m) c).key ∧
    (Cipher.advanceN H m c).n = m % rotationInterval := by
  rw [Cipher.advanceN_eq H c hc]
  exact ⟨rfl, rfl⟩

/-- **The counter never repeats under one key.** Two different operations in
the same key epoch use different counters. -/
theorem Cipher.nonce_ne (c : Cipher) (hc : c.n = 0) (i j : Nat) (hij : i ≠ j)
    (he : epoch i = epoch j) :
    (Cipher.advanceN H i c).n ≠ (Cipher.advanceN H j c).n := by
  rw [Cipher.advanceN_eq H c hc, Cipher.advanceN_eq H c hc]
  simp only [epoch, rotationInterval] at *
  omega

/-- **Rotation happens at the interval.** The operation that brings the count
to a multiple of 1000 rotates the key. -/
theorem Cipher.advance_rotates (c : Cipher) (hc : c.n = 0) (m : Nat)
    (hm : (m + 1) % rotationInterval = 0) :
    Cipher.advanceN H (m + 1) c = (Cipher.advanceN H m c).rotate H := by
  rw [Cipher.advanceN, Cipher.advance, Cipher.advanceN_eq H c hc]
  have : m % rotationInterval + 1 = rotationInterval := by
    simp only [rotationInterval] at hm ⊢; omega
  simp only [this, ↓reduceIte]

/-- **And at no other point.** Every other operation keeps the key and salt
and counts up by one. -/
theorem Cipher.advance_keeps_key (c : Cipher) (hc : c.n = 0) (m : Nat)
    (hm : (m + 1) % rotationInterval ≠ 0) :
    Cipher.advanceN H (m + 1) c =
      { Cipher.advanceN H m c with n := (Cipher.advanceN H m c).n + 1 } := by
  rw [Cipher.advanceN, Cipher.advance, Cipher.advanceN_eq H c hc]
  have : ¬ (m % rotationInterval + 1 = rotationInterval) := by
    simp only [rotationInterval] at hm ⊢; omega
  simp only [this, ↓reduceIte]

/-- **Two operations per message.** Message `i` of one direction uses
operations `2i` (the length header) and `2i + 1` (the body), so both fall in
epoch `i / 500`, and a key covers messages `500e` to `500e + 499`. -/
theorem message_ops (i : Nat) :
    epoch (2 * i) = i / 500 ∧ epoch (2 * i + 1) = i / 500 := by
  simp only [epoch, rotationInterval]
  omega

end PqNoise
