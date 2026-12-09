import PqNoiseVectors.Data
import PqNoiseHarness
import PqNoise

/-!
# The model against the Go vectors

Each `#guard` runs a function of the model on the real SHA-256, HKDF-SHA256
and ChaCha20-Poly1305 of the harness and compares the result with
`testdata/vectors.json`, for all three vectors. The build fails on any
mismatch.

What is checked, per vector:

* `Sym.init` gives the recorded initial chaining key, and `startSym` the
  recorded initial handshake hash, so the protocol name, the prologue and the
  responder's key are absorbed as the model says.
* Every act parses under `parseAct` with the vector's version byte and the
  KEM's sizes, and `chain` over its fields takes the recorded hash before the
  act to the recorded hash after it.
* `transcript` of the four acts is the recorded final hash. This is the
  function `handshake_transcript` and `transcript_binds` are about.
* `Sym.split` of the recorded final chaining key gives the two recorded
  transport keys.
* `writeMsg` under the responder's cipher gives its recorded first message,
  and `writeAll` of 1002 copies of `hello` under the initiator's cipher gives
  the recorded messages 0, 1, 500, 501, 1000 and 1001. These cross both key
  rotations, so they check `Cipher.advance`, `Cipher.rotate` and the counter
  encoding against the Go code.

What is not checked: anything involving the KEM. The vectors record no
shared secrets, so the chaining keys after each act and the AEAD tags inside
the acts are not recomputed, and the act functions of `Handshake.lean` are not
run. They are tied to the Go code by reading only.

The `Suite` built here takes its hash from the harness and its sizes from the
vector. Its KEM and AEAD are placeholders with no secrets; none of the
functions checked reads them.
-/

namespace PqNoise.Vectors

open PqNoise PqNoise.Harness

/-- A KEM with the given sizes and nothing else, for the functions that read
only the sizes. -/
def sizesKEM (P C : Nat) : KEM where
  PublicKey := Unit
  SecretKey := Unit
  pkSize := P
  ctSize := C
  keySeedSize := 0
  encSeedSize := 0
  keygen _ := none
  encaps _ _ := none
  decaps _ _ := none
  pkBytes _ := List.replicate P 0
  parsePk _ := some ()
  encaps_ct := by intros; contradiction
  pkBytes_length := by simp
  parsePk_pkBytes := by intro; rfl

/-- An AEAD that appends a zero tag, for the functions that do not read the
AEAD. -/
def unusedAEAD : AEAD where
  enc _ _ _ pt := pt ++ List.replicate 16 0
  dec _ _ _ c := some (c.take (c.length - 16))
  enc_length := by simp [macSize]
  dec_enc := by simp

/-- The suite of a vector: the real hash, the vector's version byte, name and
sizes. -/
def suite (v : Vector) : Suite :=
  ⟨sizesKEM v.pkSize v.ctSize, unusedAEAD, sha256Ops, v.version.toUInt8,
    v.protocolName.toUTF8.toList⟩

/-- The field lengths of each act, in order. -/
def lensOf (v : Vector) : List (List Nat) :=
  [lens1 (suite v), lens2 (suite v), lens3 (suite v), lens4 (suite v)]

/-- The initial chaining key and hash. -/
def checkInit (v : Vector) : Bool :=
  (Sym.init sha256Ops (suite v).name).ck == hex v.initCk &&
    (startSym (suite v) (hex v.responderStatic)).h == hex v.initH

/-- Each act parses, and `chain` over its fields takes the hash before it to
the hash after it. -/
def checkActs (v : Vector) : Bool :=
  let befores := hex v.initH :: v.acts.map (hex ·.h)
  (v.acts.zip (befores.zip (lensOf v))).all fun (a, hb, lens) =>
    let act := hex a.act
    (parseAct (suite v).version lens act).isSome &&
      chain sha256Ops hb (cut lens act.tail) == hex a.h

/-- `transcript` of the four acts is the final recorded hash. -/
def checkTranscript (v : Vector) : Bool :=
  match v.acts.getLast? with
  | some last =>
    transcript (suite v) (hex v.responderStatic) (v.acts.map (hex ·.act)) == hex last.h
  | none => false

/-- The final chaining key. -/
def finalCk (v : Vector) : Bytes :=
  match v.acts.getLast? with
  | some last => hex last.ck
  | none => []

/-- The two transport ciphers, from `Sym.split`. -/
def ciphers (v : Vector) : Cipher × Cipher :=
  Sym.split sha256Ops { ck := finalCk v, h := [], c := ⟨[], [], 0⟩ }

/-- The split gives the recorded transport keys. -/
def checkSplit (v : Vector) : Bool :=
  (ciphers v).1.key == hex v.initSend && (ciphers v).2.key == hex v.respSend

/-- The transport messages. -/
def checkMsgs (v : Vector) : Bool :=
  let hello := "hello".toUTF8.toList
  let sent := (writeAll chachaOps sha256Ops (List.replicate 1002 hello) (ciphers v).1).1
  v.msgs.all fun m =>
    if m.fromInitiator then
      hex m.pt == hello && sent[m.index]? == some (hex m.ct)
    else
      (writeMsg chachaOps sha256Ops (ciphers v).2 (hex m.pt)).1 == hex m.ct

/-- The HKDF known answers. -/
def checkHkdf : Bool :=
  hkdfKATs.all fun (salt, ikm, k1, k2) => sha256Ops.hkdf (hex salt) (hex ikm) == (hex k1, hex k2)

/-- The ChaCha20-Poly1305 known answers, sealing and opening. -/
def checkAead : Bool :=
  aeadKATs.all fun (k, n, ad, pt, ct) =>
    chachaOps.enc (hex k) n (hex ad) (hex pt) == hex ct &&
      chachaOps.dec (hex k) n (hex ad) (hex ct) == some (hex pt)

/-- Changing any one byte of a sealed message makes it fail to open, for the
first known answer with a nonempty plaintext. This checks the harness's tag
comparison, not a property of the model. -/
def checkAeadTamper : Bool :=
  match aeadKATs[3]? with
  | some (k, n, ad, _, ct) =>
    let c := hex ct
    (List.range c.length).all fun j =>
      chachaOps.dec (hex k) n (hex ad) (c.set j (c[j]! ^^^ 1)) == none
  | none => false

#guard checkHkdf
#guard checkAead
#guard checkAeadTamper
#guard vectors.length == 3
#guard vectors.all checkInit
#guard vectors.all checkActs
#guard vectors.all checkTranscript
#guard vectors.all checkSplit
#guard vectors.all checkMsgs

end PqNoise.Vectors
