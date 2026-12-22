import PqNoise.Correctness

/-!
# Transport messages

`writeMsg` is `WriteMessage` of `transport.go`: the length as two big-endian
bytes, encrypted, then the body, encrypted, each with empty associated data
and each using one operation of the sending cipher. `readMsg` is
`ReadMessage`.

* `writeAll_cipher`: after `k` messages the sending cipher has done exactly
  `2k` operations, so by `Cipher.op_uses` message `i`'s header and body use
  counters `2i % 1000` and `(2i + 1) % 1000` under the key of epoch
  `i / 500`, and by `Cipher.nonce_ne` no counter repeats within an epoch.
* `readMsg_writeMsg`: what one cipher writes, the same cipher reads back,
  for a message of at most 65535 bytes.
* `transport_both_ways`: with the cipher equalities `handshake_agrees`
  gives for an honest run, each direction's messages are read back.

The vector check runs `writeAll` on the real ChaCha20-Poly1305 and
HKDF-SHA256 against the Go code's messages 0, 1, 500, 501, 1000 and 1001,
which cross both key rotations.
-/

namespace PqNoise

variable (A : AeadOps) (H : HashOps)

/-- A length below 65536 as two big-endian bytes. -/
def be16 (n : Nat) : Bytes := [(n / 256).toUInt8, (n % 256).toUInt8]

/-- The inverse of `be16`. -/
def unbe16 : Bytes → Option Nat
  | [hi, lo] => some (hi.toNat * 256 + lo.toNat)
  | _ => none

/-- `WriteMessage`: header then body. -/
def writeMsg (c : Cipher) (m : Bytes) : Bytes × Cipher :=
  let r1 := c.encrypt H A [] (be16 m.length)
  let r2 := r1.2.encrypt H A [] m
  (r1.1 ++ r2.1, r2.2)

/-- Write each message in turn. -/
def writeAll : List Bytes → Cipher → List Bytes × Cipher
  | [], c => ([], c)
  | m :: ms, c =>
    let r := writeMsg A H c m
    let rest := writeAll ms r.2
    (r.1 :: rest.1, rest.2)

/-- `ReadMessage`: the 18-byte header, then the body. -/
def readMsg (c : Cipher) (wire : Bytes) : Option (Bytes × Cipher) :=
  match A.dec c.key c.n [] (wire.take (2 + macSize)) with
  | none => none
  | some hdr =>
    match unbe16 hdr with
    | none => none
    | some len =>
      let c1 := c.advance H
      let body := wire.drop (2 + macSize)
      if body.length ≠ len + macSize then none else
      match A.dec c1.key c1.n [] body with
      | none => none
      | some m => some (m, c1.advance H)

/-- Each message is two operations. -/
theorem writeMsg_cipher (c : Cipher) (m : Bytes) :
    (writeMsg A H c m).2 = Cipher.advanceN H 2 c := rfl

theorem advanceN_add (c : Cipher) : ∀ i j,
    Cipher.advanceN H (i + j) c = Cipher.advanceN H j (Cipher.advanceN H i c)
  | _, 0 => rfl
  | i, j + 1 => by
    rw [← Nat.add_assoc, Cipher.advanceN, advanceN_add c i j, Cipher.advanceN]

/-- **After `k` messages the cipher has done `2k` operations.** -/
theorem writeAll_cipher : ∀ (ms : List Bytes) (c : Cipher),
    (writeAll A H ms c).2 = Cipher.advanceN H (2 * ms.length) c
  | [], _ => rfl
  | m :: ms, c => by
    simp only [writeAll, writeAll_cipher ms, writeMsg_cipher, List.length_cons]
    rw [← advanceN_add]
    congr 1
    omega

theorem unbe16_be16 {n : Nat} (h : n < 65536) : unbe16 (be16 n) = some n := by
  simp only [be16, unbe16, Option.some.injEq]
  have h1 : (n / 256).toUInt8.toNat = n / 256 := by
    simp [Nat.toUInt8] <;> omega
  have h2 : (n % 256).toUInt8.toNat = n % 256 := by
    simp [Nat.toUInt8] <;> omega
  rw [h1, h2]
  omega

/-- **What a cipher writes, the same cipher reads.** -/
theorem readMsg_writeMsg (A : AEAD) (hA : A.Correct) (c : Cipher) (m : Bytes) (hm : m.length < 65536) :
    readMsg A.toAeadOps H c (writeMsg A.toAeadOps H c m).1 =
      some (m, (writeMsg A.toAeadOps H c m).2) := by
  have hl : (A.enc c.key c.n [] (be16 m.length)).length = 2 + macSize := by
    rw [A.enc_length]; rfl
  simp only [readMsg, writeMsg, Cipher.encrypt, List.take_left' hl, List.drop_left' hl,
    hA _ _ _ _, unbe16_be16 hm, A.enc_length]
  simp

/-- **Matching ciphers read each other's messages.** With the equalities
`handshake_agrees` gives for an honest run, each direction's messages are
read back. -/
theorem transport_both_ways (S : Suite) (hA : S.A.Correct)
    {i : State S .initiator .done} {r : State S .responder .done}
    (hsr : i.tr.send = r.tr.recv) (hrs : i.tr.recv = r.tr.send) (m : Bytes)
    (hm : m.length < 65536) :
    readMsg S.A.toAeadOps S.H r.tr.recv (writeMsg S.A.toAeadOps S.H i.tr.send m).1 =
        some (m, (writeMsg S.A.toAeadOps S.H i.tr.send m).2) ∧
      readMsg S.A.toAeadOps S.H i.tr.recv (writeMsg S.A.toAeadOps S.H r.tr.send m).1 =
        some (m, (writeMsg S.A.toAeadOps S.H r.tr.send m).2) := by
  rw [← hsr, hrs]
  exact ⟨readMsg_writeMsg S.H S.A hA _ m hm, readMsg_writeMsg S.H S.A hA _ m hm⟩

end PqNoise
