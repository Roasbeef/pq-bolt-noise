import PqNoiseVCV.Suite

/-!
# The games the proof reduces to

Four assumptions, as in `docs/formal/easycrypt/Handshake.ec`.

* IND-CCA of the ML-KEM half alone, as a real-or-random game with the bit
  fixed. The adversary receives the public key, a key and the challenge
  ciphertext at once, and may decapsulate any other ciphertext. With `false`
  the key is the encapsulated one, and with `true` a uniform one, as in
  EasyCrypt's `IND_CCA_P(K, O_CCA2_Default, A).main(b)`. This is not VCVio's
  two-phase `KEMScheme.IND_CCA_Game`, which samples the bit itself.
* `DualGame`: HKDF is a PRF keyed by the first component of its input
  keying material, the 32-byte ML-KEM secret, with the salt and the Diffie-Hellman value
  as the PRF's input, both chosen by the adversary. This is VCVio's
  `PRFScheme` with a uniform key, and its ideal side is VCVio's lazy random
  oracle. A 64-byte answer is sampled as a pair of uniform halves, as in
  EasyCrypt. It replaces draft 0's `IkmGame`, which fixed the salt to `ck0`.
* `MuGame`: HKDF keyed by its salt is a PRF in the multi-key setting. Keys
  are named by an index and sampled on first use, which is a lazy random
  oracle from indices to keys. The ideal side is a lazy random oracle from
  pairs of index and input.
* `SPR`: the transport id resists second preimages for an honestly
  generated hybrid key. The finder is handed both halves of the key pair
  and wins if it returns a different public key with the same id.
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

/-- HKDF keyed by the ML-KEM secret, as a PRF of the salt and the
Diffie-Hellman value. -/
def dualPRF : PRFScheme S.W (S.W × S.DH) (S.W × S.W) where
  keygen := $ᵗ S.W
  eval k x := S.hkdf x.1 (some (k, x.2))

/-- The oracles of a `DualGame` adversary. -/
abbrev dualSpec := PRFScheme.PRFOracleSpec (S.W × S.DH) (S.W × S.W)

/-- `DualGame(DualReal, D)`. -/
def dualReal (D : OracleComp (dualSpec S) Bool) : ProbComp Bool :=
  (dualPRF S).prfRealExperiment D

/-- `DualGame(DualIdeal, D)`. -/
def dualIdeal (D : OracleComp (dualSpec S) Bool) : ProbComp Bool :=
  PRFScheme.prfIdealExperiment D

/-! ## The multi-key assumption -/

/-- An index names a chaining key by the salt and the Diffie-Hellman value
mixed in at act three, and the shared secrets mixed in after it. -/
abbrev Idx := (S.W × S.DH) × List S.SS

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

/-! ## Second preimages of the transport id -/

/-- A second preimage finder, EasyCrypt's `SprAdv`: given an honest key
pair, it returns a public key. -/
structure SprAdversary where
  /-- The finder's program. -/
  find : S.PK → S.SK → ProbComp S.PK

/-- `SPR(F)`: the finder wins if it returns a public key other than the
honest one with the same transport id. -/
def spr (F : SprAdversary S) : ProbComp Bool := do
  let k ← S.hkeygen
  let x ← F.find k.1 k.2
  return decide (x ≠ k.1 ∧ S.tid x = S.tid k.1)

end PqNoise.VCV
