import PqNoiseVCV.Suite

/-!
# The games the proof reduces to

Three assumptions, as in `docs/formal/easycrypt/Handshake.ec`.

* IND-CCA of the ML-KEM half alone, as a real-or-random game with the bit
  fixed. The adversary receives the public key, a key and the challenge
  ciphertext at once, and may decapsulate any other ciphertext. With `false`
  the key is the encapsulated one, and with `true` a uniform one, as in
  EasyCrypt's `IND_CCA_P(K, O_CCA2_Default, A).main(b)`. This is not VCVio's
  two-phase `KEMScheme.IND_CCA_Game`, which samples the bit itself.
* `IkmGame`: HKDF at the constant salt `ck0` is a PRF keyed by the first
  half of its input keying material, the ML-KEM secret, with the
  Diffie-Hellman value as its input. This is VCVio's `PRFScheme` with a
  uniform key, and its ideal side is VCVio's lazy random oracle. A 64-byte
  answer is sampled as a pair of uniform halves, as in EasyCrypt.
* `MuGame`: HKDF keyed by its salt is a PRF in the multi-key setting. Keys
  are named by an index and sampled on first use, which is a lazy random
  oracle from indices to keys. The ideal side is a lazy random oracle from
  pairs of index and input.
-/

namespace PqNoise.VCV

open OracleComp OracleSpec

variable (S : Suite)

/-! ## IND-CCA of the ML-KEM half -/

/-- The decapsulation oracle of the IND-CCA game. -/
abbrev decSpec : OracleSpec S.MCT := S.MCT →ₒ Option S.W

/-- An IND-CCA adversary: given the public key, a key and the challenge
ciphertext, with uniform sampling and the decapsulation oracle. -/
structure CCAAdversary where
  /-- The adversary's program. -/
  run : S.MPK → S.W → S.MCT → OracleComp (unifSpec + decSpec S) Bool

/-- The decapsulation oracle that refuses the challenge ciphertext, as
EasyCrypt's `O_CCA2_Default`. -/
def decImpl (sk : S.MSK) (c : S.MCT) : QueryImpl (decSpec S) ProbComp where
  toFun c' := pure (if c' = c then none else S.dec sk c')

/-- The IND-CCA game with the bit fixed. `false` gives the encapsulated key
and `true` a uniform one. -/
def indCCA (b : Bool) (A : CCAAdversary S) : ProbComp Bool := do
  let kp ← S.kg
  let e ← S.enc kp.1
  let k ← if b then $ᵗ S.W else pure e.1
  simulateQ (unifSpec.passthrough + decImpl S kp.2 e.2) (A.run kp.1 k e.2)

/-! ## The first key derivation assumption -/

/-- HKDF at the salt `ck0`, keyed by the ML-KEM secret, as a PRF of the
Diffie-Hellman value. -/
def ikmPRF : PRFScheme S.W S.DH (S.W × S.W) where
  keygen := $ᵗ S.W
  eval k x := S.hkdf S.ck0 (some (k, x))

/-- The oracles of an `IkmGame` adversary. -/
abbrev ikmSpec := PRFScheme.PRFOracleSpec S.DH (S.W × S.W)

/-- `IkmGame(IkmReal, D)`. -/
def ikmReal (D : OracleComp (ikmSpec S) Bool) : ProbComp Bool :=
  (ikmPRF S).prfRealExperiment D

/-- `IkmGame(IkmIdeal, D)`. -/
def ikmIdeal (D : OracleComp (ikmSpec S) Bool) : ProbComp Bool :=
  PRFScheme.prfIdealExperiment D

/-! ## The multi-key assumption -/

/-- An index names a chaining key by the Diffie-Hellman value of act one and
the shared secrets mixed in after it. -/
abbrev Idx := S.DH × List S.SS

/-- The oracles of a `MuGame` adversary. -/
abbrev muSpec := unifSpec + ((Idx S × Option S.SS) →ₒ (S.W × S.W))

/-- `MuReal`: a key per index, sampled on first use, and HKDF under it. -/
def muRealImpl :
    QueryImpl (muSpec S) (StateT ((Idx S →ₒ S.W).QueryCache) ProbComp) :=
  (QueryImpl.ofLift unifSpec (StateT ((Idx S →ₒ S.W).QueryCache) ProbComp) :
      QueryImpl unifSpec _) +
    (⟨fun q => do
      let k ← (randomOracle (spec := Idx S →ₒ S.W)) q.1
      return S.hkdf k q.2⟩ : QueryImpl ((Idx S × Option S.SS) →ₒ (S.W × S.W)) _)

/-- `MuGame(MuReal, D)`. -/
def muReal (D : OracleComp (muSpec S) Bool) : ProbComp Bool :=
  (simulateQ (muRealImpl S) D).run' ∅

/-- `MuGame(MuIdeal, D)`: a random function of the index and the input. -/
def muIdeal (D : OracleComp (muSpec S) Bool) : ProbComp Bool :=
  (simulateQ ((Idx S × Option S.SS) →ₒ (S.W × S.W)).romImpl D).run' ∅

end PqNoise.VCV
