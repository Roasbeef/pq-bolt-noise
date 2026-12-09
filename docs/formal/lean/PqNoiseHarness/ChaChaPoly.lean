import PqNoiseHarness.Sha256

/-!
# HKDF-SHA256 and ChaCha20-Poly1305

Executable versions of the two remaining primitives, written from RFC 5869
and RFC 8439, used only by the vector check. Nothing here is proven. The
check at the end compares them with answers the Go generator computed with
`golang.org/x/crypto`, and the vector check compares the transport messages
they produce with the Go code's, which would fail on any error in either.

The Poly1305 arithmetic uses `Nat`, so there is no limb code to get wrong.
-/

namespace PqNoise.Harness

open Sha256

/-- `HKDF(salt, ikm)` with empty info and 64 bytes of output, cut in two, as
BOLT 8 and `cipher.go` use it. -/
def hkdf (salt ikm : ByteArray) : ByteArray × ByteArray :=
  let prk := hmac salt ikm
  let t1 := hmac prk ⟨#[1]⟩
  let t2 := hmac prk (t1 ++ ⟨#[2]⟩)
  (t1, t2)

/-- The little-endian 32-bit word at byte offset `i`. -/
@[inline] def le32 (b : ByteArray) (i : Nat) : UInt32 :=
  (b.get! i).toUInt32 ||| (b.get! (i + 1)).toUInt32 <<< 8 |||
    (b.get! (i + 2)).toUInt32 <<< 16 ||| (b.get! (i + 3)).toUInt32 <<< 24

/-- Rotate left by `n` bits, for `0 < n < 32`. -/
@[inline] def rotl (x n : UInt32) : UInt32 := (x <<< n) ||| (x >>> (32 - n))

/-- The ChaCha quarter round on positions `a b c d` of the state. -/
def qr (s : Array UInt32) (a b c d : Nat) : Array UInt32 := Id.run do
  let mut s := s
  s := s.set! a (s[a]! + s[b]!); s := s.set! d (rotl (s[d]! ^^^ s[a]!) 16)
  s := s.set! c (s[c]! + s[d]!); s := s.set! b (rotl (s[b]! ^^^ s[c]!) 12)
  s := s.set! a (s[a]! + s[b]!); s := s.set! d (rotl (s[d]! ^^^ s[a]!) 8)
  s := s.set! c (s[c]! + s[d]!); s := s.set! b (rotl (s[b]! ^^^ s[c]!) 7)
  return s

/-- One 64-byte ChaCha20 block for a 32-byte key, a block counter and a
12-byte nonce. -/
def block (key : ByteArray) (counter : UInt32) (nonce : ByteArray) : ByteArray := Id.run do
  let init : Array UInt32 := #[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
    le32 key 0, le32 key 4, le32 key 8, le32 key 12,
    le32 key 16, le32 key 20, le32 key 24, le32 key 28,
    counter, le32 nonce 0, le32 nonce 4, le32 nonce 8]
  let mut s := init
  for _ in [0:10] do
    s := qr s 0 4 8 12
    s := qr s 1 5 9 13
    s := qr s 2 6 10 14
    s := qr s 3 7 11 15
    s := qr s 0 5 10 15
    s := qr s 1 6 11 12
    s := qr s 2 7 8 13
    s := qr s 3 4 9 14
  let mut out : ByteArray := ByteArray.empty
  for i in [0:16] do
    let w := s[i]! + init[i]!
    out := out.push w.toUInt8
    out := out.push (w >>> 8).toUInt8
    out := out.push (w >>> 16).toUInt8
    out := out.push (w >>> 24).toUInt8
  return out

/-- ChaCha20 encryption from block counter `ctr`: XOR with the keystream. -/
def chacha20 (key : ByteArray) (ctr : UInt32) (nonce m : ByteArray) : ByteArray := Id.run do
  let mut out : ByteArray := ByteArray.empty
  let nblocks := (m.size + 63) / 64
  for j in [0:nblocks] do
    let ks := block key (ctr + j.toUInt32) nonce
    for i in [0:64] do
      let p := 64 * j + i
      if p < m.size then
        out := out.push (m.get! p ^^^ ks.get! i)
  return out

/-- A little-endian byte string as a number. -/
def leNat (b : ByteArray) : Nat :=
  b.toList.foldr (fun x acc => acc * 256 + x.toNat) 0

/-- A number as `n` little-endian bytes. -/
def natLe (x n : Nat) : ByteArray :=
  ⟨((List.range n).map fun i => ((x >>> (8 * i)) % 256).toUInt8).toArray⟩

/-- Poly1305 of `m` under a 32-byte one-time key. -/
def poly1305 (key m : ByteArray) : ByteArray :=
  let r := leNat (key.extract 0 16) &&& 0x0ffffffc0ffffffc0ffffffc0fffffff
  let s := leNat (key.extract 16 32)
  let p := 2 ^ 130 - 5
  let nblocks := (m.size + 15) / 16
  let acc := (List.range nblocks).foldl (fun acc j =>
    let chunk := m.extract (16 * j) (16 * j + 16)
    let n := leNat chunk + 2 ^ (8 * chunk.size)
    (acc + n) * r % p) 0
  natLe ((acc + s) % 2 ^ 128) 16

/-- Zero bytes up to a multiple of 16. -/
def pad16 (n : Nat) : ByteArray := ⟨Array.replicate ((16 - n % 16) % 16) 0⟩

/-- The Poly1305 input of the AEAD construction. -/
def macData (ad ct : ByteArray) : ByteArray :=
  ad ++ pad16 ad.size ++ ct ++ pad16 ct.size ++ natLe ad.size 8 ++ natLe ct.size 8

/-- ChaCha20-Poly1305 sealing: ciphertext then tag. -/
def aeadSeal (key nonce ad pt : ByteArray) : ByteArray :=
  let otk := (block key 0 nonce).extract 0 32
  let ct := chacha20 key 1 nonce pt
  ct ++ poly1305 otk (macData ad ct)

/-- ChaCha20-Poly1305 opening, `none` if the tag does not verify. -/
def aeadOpen (key nonce ad c : ByteArray) : Option ByteArray :=
  if c.size < 16 then none else
  let ct := c.extract 0 (c.size - 16)
  let tag := c.extract (c.size - 16) c.size
  let otk := (block key 0 nonce).extract 0 32
  if poly1305 otk (macData ad ct) == tag then some (chacha20 key 1 nonce ct) else none

/-- BOLT 8's nonce: four zero bytes, then the counter as a little-endian
64-bit integer. -/
def nonce (n : Nat) : ByteArray := ⟨#[0, 0, 0, 0]⟩ ++ natLe n 8

end PqNoise.Harness
