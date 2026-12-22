import PqNoiseHarness.ChaChaPoly
import PqNoise.Symmetric

/-!
# The real primitives as the model's operations

`sha256Ops`, `sha256Hkdf3` and `chachaOps` instantiate the model's
`HashOps`, `Hkdf3` and `AeadOps` with the executable SHA-256, HKDF-SHA256 and
ChaCha20-Poly1305 of this harness, converting between the model's `List UInt8` and `ByteArray`. They
carry no laws: the vector check runs the model's functions on them and
compares the results with the Go code's.
-/

namespace PqNoise.Harness

/-- A model byte string as a `ByteArray`. -/
def toBA (b : Bytes) : ByteArray := ⟨b.toArray⟩

/-- SHA-256 and HKDF-SHA256. -/
def sha256Ops : HashOps where
  hash x := (Sha256.hash (toBA x)).toList
  hkdf salt ikm :=
    let r := hkdf (toBA salt) (toBA ikm)
    (r.1.toList, r.2.toList)

/-- HKDF-SHA256 with empty info and 96 bytes of output, cut in three, as
`mixKeyAndHash` in `cipher.go` reads it. -/
def sha256Hkdf3 : Hkdf3 := fun salt ikm =>
  let prk := Sha256.hmac (toBA salt) (toBA ikm)
  let t1 := Sha256.hmac prk ⟨#[1]⟩
  let t2 := Sha256.hmac prk (t1 ++ ⟨#[2]⟩)
  let t3 := Sha256.hmac prk (t2 ++ ⟨#[3]⟩)
  (t1.toList, t2.toList, t3.toList)

/-- ChaCha20-Poly1305 with BOLT 8's nonce encoding. -/
def chachaOps : AeadOps where
  enc k n ad pt := (aeadSeal (toBA k) (nonce n) (toBA ad) (toBA pt)).toList
  dec k n ad c := (aeadOpen (toBA k) (nonce n) (toBA ad) (toBA c)).map ByteArray.toList

/-- Decode lowercase hex. -/
def hex (s : String) : Bytes :=
  let d := fun (c : Char) =>
    if c.isDigit then c.toNat - '0'.toNat else c.toNat - 'a'.toNat + 10
  let rec go : List Char → Bytes
    | a :: b :: rest => (d a * 16 + d b).toUInt8 :: go rest
    | _ => []
  go s.toList

end PqNoise.Harness
