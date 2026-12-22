import VCVio.CryptoFoundations.PRF
import VCVio.OracleComp.SimSemantics.StateT.Measure
import VCVio.OracleComp.QueryTracking.RandomOracle.Basic

/-!
# The primitives of the handshake, abstract

This file fixes what the games of this workspace assume about the suite, in
the same shape as `docs/formal/easycrypt/Handshake.ec`. The ML-KEM half of
the hybrid KEM is a key generation distribution, an encapsulation
distribution and a decapsulation that may fail. The Diffie-Hellman half is a
key generation distribution and a total shared value function. HKDF is a
function of a salt and an optional input keying material. The handshake hash
and the AEAD are functions about which nothing is assumed.

Everything is a field of one structure, `Suite`, so that each game and each
theorem takes the suite as a single argument. Every 32-byte value of the spec
(chaining keys, handshake keys, transport keys, ML-KEM secrets) is one type
`W`, sampled uniformly by `SampleableType`. Nothing here fixes `W` to 32
bytes, since no result depends on its size.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

/-- The abstract suite: types and operations of the hybrid KEM, HKDF, the
handshake hash and the AEAD. -/
structure Suite where
  /-- Keys, chaining keys and ML-KEM secrets. -/
  W : Type
  /-- ML-KEM public keys. -/
  MPK : Type
  /-- ML-KEM secret keys. -/
  MSK : Type
  /-- ML-KEM ciphertexts. -/
  MCT : Type
  /-- Diffie-Hellman public keys. -/
  DPK : Type
  /-- Diffie-Hellman secret keys. -/
  DSK : Type
  /-- Diffie-Hellman shared values. -/
  DH : Type
  /-- Handshake hash states. -/
  H : Type
  /-- AEAD outputs for the empty plaintext. -/
  Tag : Type
  /-- AEAD outputs for an encrypted public key. -/
  CPK : Type
  /-- AEAD outputs for an encrypted KEM ciphertext. -/
  CCT : Type
  /-- Uniform sampling of keys. -/
  [sampW : SampleableType W]
  /-- Keys can be compared. -/
  [decW : DecidableEq W]
  /-- ML-KEM ciphertexts can be compared, as the responder compares one with the initiator's. -/
  [decMCT : DecidableEq MCT]
  /-- Diffie-Hellman values can be compared, as the random oracle tables are keyed by them. -/
  [decDH : DecidableEq DH]
  /-- A default key, for values written before they are read. -/
  [inhW : Inhabited W]
  /-- A default Diffie-Hellman value, for the same reason. -/
  [inhDH : Inhabited DH]
  /-- A default hash state, for the same reason. -/
  [inhH : Inhabited H]
  /-- ML-KEM key generation. -/
  kg : ProbComp (MPK × MSK)
  /-- ML-KEM encapsulation: the shared secret and the ciphertext. -/
  enc : MPK → ProbComp (W × MCT)
  /-- ML-KEM decapsulation, `none` on failure. -/
  dec : MSK → MCT → Option W
  /-- Whether a received byte string parses as an ML-KEM public key. -/
  mpkOk : MPK → Bool
  /-- Diffie-Hellman key generation. -/
  dkg : ProbComp (DPK × DSK)
  /-- The Diffie-Hellman shared value. -/
  dh : DSK → DPK → DH
  /-- Whether a received byte string parses as a Diffie-Hellman public key. -/
  dpkOk : DPK → Bool
  /-- HKDF of a salt and an input keying material, cut into two halves. The
  input is `none` for the zero-length input of the final split. -/
  hkdf : W → Option (W × DH) → W × W
  /-- The chaining key after initialization. -/
  ck0 : W
  /-- The handshake hash after initialization, from the responder's static
  public key. -/
  h0 : (MPK × DPK) → H
  /-- Mix a hybrid ciphertext into the hash. -/
  mixct : H → (MCT × DPK) → H
  /-- Mix a hybrid public key into the hash. -/
  mixpk : H → (MPK × DPK) → H
  /-- Mix a tag into the hash. -/
  mixtag : H → Tag → H
  /-- Mix an encrypted public key into the hash. -/
  mixcpk : H → CPK → H
  /-- Mix an encrypted ciphertext into the hash. -/
  mixcct : H → CCT → H
  /-- Encrypt the empty plaintext under a key, nonce and associated data. -/
  seal0 : W → Nat → H → Tag
  /-- Check a tag for the empty plaintext. -/
  open0 : W → Nat → H → Tag → Bool
  /-- Encrypt a public key. -/
  sealpk : W → Nat → H → (MPK × DPK) → CPK
  /-- Decrypt a public key. -/
  openpk : W → Nat → H → CPK → Option (MPK × DPK)
  /-- Encrypt a KEM ciphertext. -/
  sealct : W → Nat → H → (MCT × DPK) → CCT
  /-- Decrypt a KEM ciphertext. -/
  openct : W → Nat → H → CCT → Option (MCT × DPK)

attribute [instance] Suite.sampW Suite.decW Suite.decMCT Suite.decDH Suite.inhW Suite.inhDH
  Suite.inhH

namespace Suite

variable (S : Suite)

/-- A hybrid public key: the ML-KEM key followed by the Diffie-Hellman one. -/
abbrev PK := S.MPK × S.DPK

/-- A hybrid secret key. -/
abbrev SK := S.MSK × S.DSK

/-- A hybrid ciphertext: the ML-KEM ciphertext followed by a fresh
Diffie-Hellman public key. -/
abbrev CT := S.MCT × S.DPK

/-- A hybrid shared secret: the ML-KEM secret followed by the Diffie-Hellman
value, with no combiner. -/
abbrev SS := S.W × S.DH

/-- Act one without its version byte. -/
abbrev Act1 := S.PK × S.CT × S.Tag

/-- Act two without its version byte. -/
abbrev Act2 := S.CT × S.Tag

/-- Act three without its version byte. -/
abbrev Act3 := S.CPK × S.Tag

/-- Act four without its version byte. -/
abbrev Act4 := S.CCT × S.Tag

/-- Whether a received hybrid public key parses: both halves must. -/
def pkOk (pk : S.PK) : Bool := S.mpkOk pk.1 && S.dpkOk pk.2

/-- Hybrid decapsulation. A ciphertext whose Diffie-Hellman half does not
parse is a failure, as is a failure of the ML-KEM half. -/
def hdec (sk : S.SK) (c : S.CT) : Option S.SS :=
  if S.dpkOk c.2 then (S.dec sk.1 c.1).map fun k => (k, S.dh sk.2 c.2) else none

/-- Hybrid key generation. -/
def hkeygen : ProbComp (S.PK × S.SK) := do
  let m ← S.kg
  let d ← S.dkg
  return ((m.1, d.1), (m.2, d.2))

/-- Hybrid encapsulation: ML-KEM to the first half of the key, and a fresh
Diffie-Hellman key pair whose public key is the second half of the
ciphertext. -/
def hencaps (pk : S.PK) : ProbComp (S.SS × S.CT) := do
  let e ← S.enc pk.1
  let d ← S.dkg
  return ((e.1, S.dh d.2 pk.2), (e.2, d.1))

end Suite

/-- Which pair the game stores when the initiator accepts: the real
transport keys, or a fresh uniform pair. -/
inductive Mode where
  /-- The real transport keys. -/
  | real
  /-- A fresh uniform pair. -/
  | rand

/-- `RealKey.pick` and `RandKey.pick` of the EasyCrypt model. -/
def Mode.pick (S : Suite) : Mode → S.W × S.W → ProbComp (S.W × S.W)
  | .real, k => pure k
  | .rand, _ => do
    let a ← $ᵗ S.W
    let b ← $ᵗ S.W
    return (a, b)

end PqNoise.VCV
