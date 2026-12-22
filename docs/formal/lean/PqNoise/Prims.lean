/-!
# The primitives as structures

The handshake is written against three abstract primitives, so that every
theorem holds for any instantiation.

* `KEM` is the Lean counterpart of the Go interface `kem.Scheme` from
  pq-sphinx, as the handshake uses it: key derivation from a seed,
  encapsulation from a seed, decapsulation, and the byte encoding and parsing
  of public keys. Its laws are the sizes the wire format depends on and that
  parsing an encoded key gives the key back. Correctness is kept apart from
  the structure, in two forms, as in pq-sphinx's `Kem.lean`: `RoundTrips` for
  one encapsulation, and `CorrectKEM` for a scheme where every encapsulation
  round trips. ML-KEM has a nonzero decapsulation failure rate, so it is not
  offered as a `CorrectKEM`, and neither is any hybrid containing it.
* `HashOps` is SHA-256 and HKDF-SHA256 as two functions with no laws. Nothing
  proven here assumes anything of them. Where a property needs the hash to
  behave, the theorem names the collision it would take to break it.
* `AeadOps` is ChaCha20-Poly1305 as two functions, and `AEAD` adds two laws:
  the ciphertext is the plaintext's length plus a 16-byte tag, and decryption
  inverts encryption. Both hold of the real cipher. Authenticity is not a law
  of the structure. Any universal form of it ("no other ciphertext decrypts")
  is false of every real AEAD, since anyone can encrypt under any key, and it
  would contradict the inversion law. It appears instead as a named event
  about specific values in the theorems of `Tamper.lean`.

The operations without laws are separate structures so that the vector check
can run the model's functions on the real primitives without proving
anything about them.
-/

namespace PqNoise

/-- A byte string. -/
abbrev Bytes := List UInt8

/-- A key encapsulation mechanism, as `kem.Scheme` presents one to the
handshake. Every operation is a deterministic function of its seed, as in the
Go code, and returns `none` where the Go code returns an error. -/
structure KEM where
  /-- Parsed encapsulation keys. -/
  PublicKey : Type
  /-- Decapsulation keys. -/
  SecretKey : Type
  /-- `PublicKeySize`. -/
  pkSize : Nat
  /-- `CiphertextSize`. -/
  ctSize : Nat
  /-- `KeySeedSize`. -/
  keySeedSize : Nat
  /-- `EncapSeedSize`. -/
  encSeedSize : Nat
  /-- `DeriveKeyPair`. -/
  keygen : Bytes → Option (PublicKey × SecretKey)
  /-- `Encapsulate`: the ciphertext and the shared secret. -/
  encaps : PublicKey → Bytes → Option (Bytes × Bytes)
  /-- `Decapsulate`. -/
  decaps : SecretKey → Bytes → Option Bytes
  /-- `PublicKey.Bytes`. -/
  pkBytes : PublicKey → Bytes
  /-- `ParsePublicKey`. -/
  parsePk : Bytes → Option PublicKey
  /-- Every ciphertext has the scheme's size. -/
  encaps_ct : ∀ pk seed ct ss, encaps pk seed = some (ct, ss) → ct.length = ctSize
  /-- Every encoded public key has the scheme's size. -/
  pkBytes_length : ∀ pk, (pkBytes pk).length = pkSize
  /-- Parsing an encoded public key gives the key back. -/
  parsePk_pkBytes : ∀ pk, parsePk (pkBytes pk) = some pk

/-- One encapsulation round trips: if encapsulating to `pk` under `seed`
succeeds, decapsulating the ciphertext with `sk` returns the same secret. -/
def KEM.RoundTrips (K : KEM) (pk : K.PublicKey) (sk : K.SecretKey)
    (seed : Bytes) : Prop :=
  ∀ ct ss, K.encaps pk seed = some (ct, ss) → K.decaps sk ct = some ss

/-- A perfectly correct KEM: every encapsulation to a derived key pair round
trips, for every key seed and every encapsulation seed. -/
structure CorrectKEM extends KEM where
  /-- Decapsulation inverts encapsulation for every derived key pair. -/
  correct : ∀ keySeed pk sk, keygen keySeed = some (pk, sk) →
    ∀ seed, toKEM.RoundTrips pk sk seed

/-- The hash and the key derivation function, with no laws. -/
structure HashOps where
  /-- SHA-256. -/
  hash : Bytes → Bytes
  /-- `HKDF(salt, ikm)`: HKDF-SHA256 with empty info, cut into two
  32-byte halves. -/
  hkdf : Bytes → Bytes → Bytes × Bytes

/-- The AEAD as two functions of key, nonce counter, associated data and
input, with no laws. -/
structure AeadOps where
  /-- `encryptWithAD`. -/
  enc : Bytes → Nat → Bytes → Bytes → Bytes
  /-- `decryptWithAD`, `none` when the tag does not verify. -/
  dec : Bytes → Nat → Bytes → Bytes → Option Bytes

/-- The length of a Poly1305 tag. -/
def macSize : Nat := 16

/-- An AEAD whose ciphertexts are the plaintext's length plus the tag, the
law the layout of the acts rests on. -/
structure AEAD extends AeadOps where
  /-- A ciphertext is the plaintext's length plus the tag. -/
  enc_length : ∀ k n ad pt, (enc k n ad pt).length = pt.length + macSize

/-- Decryption inverts encryption, the law the handshake's correctness needs.
It is a hypothesis of the theorems that use it rather than a field of `AEAD`,
so that the vector check can run the model on the executable
ChaCha20-Poly1305, about which it is not proved. -/
def AEAD.Correct (A : AEAD) : Prop :=
  ∀ k n ad pt, A.dec k n ad (A.enc k n ad pt) = some pt

/-- `x` and `y` are a collision of the hash: different inputs, equal
outputs. -/
def Collides (H : HashOps) (x y : Bytes) : Prop :=
  x ≠ y ∧ H.hash x = H.hash y

end PqNoise
