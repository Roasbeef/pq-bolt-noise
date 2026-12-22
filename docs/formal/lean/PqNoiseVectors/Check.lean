import PqNoiseVectors.Data
import PqNoiseHarness
import PqNoise

/-!
# The model against the Go vectors

Each `#guard` runs a function of the model on the real SHA-256, HKDF-SHA256
(with two and with three outputs) and ChaCha20-Poly1305 of the harness and compares the result with
`testdata/vectors.json`, for all four vectors. The build fails on any
mismatch.

What is checked, per vector:

* `Sym.init` gives the recorded initial chaining key, and `startSym` the
  recorded initial handshake hash, so the protocol name and the prologue are
  absorbed as the model says.
* `transportId` of the responder's static key is the recorded transport id,
  the value `id.go` computes.
* Every act parses under `parseAct` with the vector's version byte and the
  KEM's sizes, and `chain` over its fields takes the recorded hash before the
  act to the recorded hash after it, with `pskHash` of the transport id in
  front of act one's fields.
* `transcript` of the transport id and the four acts is the recorded final
  hash. This is the function `handshake_transcript` and `transcript_binds`
  are about.
* `Sym.split` of the recorded final chaining key gives the two recorded
  transport keys.
* `writeMsg` under the responder's cipher gives its recorded first message,
  and `writeAll` of 1002 copies of `hello` under the initiator's cipher gives
  the recorded messages 0, 1, 500, 501, 1000 and 1001. These cross both key
  rotations, so they check `Cipher.advance`, `Cipher.rotate` and the counter
  encoding against the Go code.

* `handshake`, the honest run of `Handshake.lean`, run end to end: both
  ends, all eight act functions, on the harness's SHA-256, HKDF and
  ChaCha20-Poly1305 and on `replayKEM`, with the initiator built from the
  responder's transport id alone, gives the four recorded acts byte for
  byte, the recorded transport keys on both ends, the recorded final hash on
  both ends, the responder's static key at the initiator and the initiator's
  at the responder. So every chaining key, every AEAD tag, the encrypted
  static keys of acts two and three and the encrypted ciphertexts of acts
  three and four are recomputed by the model and agree with the Go code.

What is not checked: the KEM itself. `replayKEM` answers each operation from
the vector's record of what the Go KEM returned, and refuses anything else,
so the check shows that the model and `machine.go` make the same KEM calls,
each seed slot paired with the same key, and use the answers the same way,
not that the answers are right. The seed values are only labels here, since
the run and the table read the same fields; `TestVectors` checks them, and
the rest of the record, against SHAKE-256 and the Go KEM.

The structural checks above use a `Suite` whose KEM is a placeholder with
the vector's sizes; none of the functions they run reads the KEM.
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

/-- The harness's ChaCha20-Poly1305 as an `AEAD`. The length law is not
proved of the harness's code, so `enc` falls back to the plaintext and a zero
tag when the harness's output has the wrong length. A fallback ciphertext
matches no recorded act, so the checks below would fail if one occurred. -/
def chachaAEAD : AEAD where
  enc k n ad pt :=
    let c := chachaOps.enc k n ad pt
    if c.length = pt.length + macSize then c else pt ++ List.replicate macSize 0
  dec := chachaOps.dec
  enc_length := by
    intro k n ad pt
    simp only
    split
    · assumption
    · simp

/-- The key seeds of a vector, each with the public key it derives: the two
static keys and the initiator's ephemeral key. -/
def keyTable (v : Vector) : List (Bytes × Bytes) :=
  [(hex v.initKeySeed, hex v.initiatorStatic), (hex v.respKeySeed, hex v.responderStatic),
    (hex v.ephSeed, hex v.ephemeral)]

/-- A KEM that replays a vector's run. A secret key is its key seed. Key
generation, encapsulation and decapsulation answer from the vector's record
of what the Go KEM returned and fail on anything not in it, so a run on this
KEM completes only if it makes the recorded calls. -/
def replayKEM (v : Vector) : KEM where
  PublicKey := {b : Bytes // b.length = v.pkSize}
  SecretKey := Bytes
  pkSize := v.pkSize
  ctSize := v.ctSize
  keySeedSize := (hex v.ephSeed).length
  encSeedSize := (v.encs.head?.map (hex ·.seed)).getD [] |>.length
  keygen seed :=
    match List.lookup seed (keyTable v) with
    | some pk => if h : pk.length = v.pkSize then some (⟨pk, h⟩, seed) else none
    | none => none
  encaps pk seed :=
    match v.encs.find? (fun e => hex e.pk == pk.1 && hex e.seed == seed) with
    | some e => if (hex e.ct).length = v.ctSize then some (hex e.ct, hex e.ss) else none
    | none => none
  decaps sk ct :=
    match List.lookup sk (keyTable v) with
    | some pk => (v.encs.find? (fun e => hex e.pk == pk && hex e.ct == ct)).map (hex ·.ss)
    | none => none
  pkBytes pk := pk.1
  parsePk b := if h : b.length = v.pkSize then some ⟨b, h⟩ else none
  encaps_ct := by
    intro pk seed ct ss h
    split at h
    · split at h
      · simp only [Option.some.injEq, Prod.mk.injEq] at h
        obtain ⟨rfl, -⟩ := h
        assumption
      · contradiction
    · contradiction
  pkBytes_length pk := pk.2
  parsePk_pkBytes pk := by simp [pk.2]

/-- The suite of a vector: the real hash, the vector's version byte, name and
sizes. -/
def suite (v : Vector) : Suite :=
  ⟨sizesKEM v.pkSize v.ctSize, chachaAEAD, sha256Ops, sha256Hkdf3, v.version.toUInt8,
    v.protocolName.toUTF8.toList⟩

/-- The field lengths of each act, in order. -/
def lensOf (v : Vector) : List (List Nat) :=
  [lens1 (suite v), lens2 (suite v), lens3 (suite v), lens4 (suite v)]

/-- The initial chaining key and hash. -/
def checkInit (v : Vector) : Bool :=
  (Sym.init sha256Ops (suite v).name).ck == hex v.initCk &&
    (startSym (suite v)).h == hex v.initH

/-- The responder's transport id. -/
def checkId (v : Vector) : Bool :=
  transportId (suite v) (hex v.responderStatic) == hex v.responderId

/-- Each act parses, and `chain` over its fields takes the hash before it to
the hash after it. Act one's fields follow what the pre-shared key mixes in,
which is computed from the recorded initial chaining key. -/
def checkActs (v : Vector) : Bool :=
  let psk := pskHash (suite v) (hex v.initCk) (hex v.responderId)
  let befores := hex v.initH :: v.acts.map (hex ·.h)
  let prefixes : List (List Bytes) := [psk] :: List.replicate 3 []
  (v.acts.zip (befores.zip ((lensOf v).zip prefixes))).all fun (a, hb, lens, pre) =>
    let act := hex a.act
    (parseAct (suite v).version lens act).isSome &&
      chain sha256Ops hb (pre ++ cut lens act.tail) == hex a.h

/-- `transcript` of the transport id and the four acts is the final recorded
hash. -/
def checkTranscript (v : Vector) : Bool :=
  match v.acts.getLast? with
  | some last =>
    transcript (suite v) (hex v.responderId) (v.acts.map (hex ·.act)) == hex last.h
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

/-- The suite of a vector for running the handshake: the replayed KEM and
the harness's hash and AEAD. -/
def replaySuite (v : Vector) : Suite :=
  ⟨replayKEM v, chachaAEAD, sha256Ops, sha256Hkdf3, v.version.toUInt8,
    v.protocolName.toUTF8.toList⟩

/-- The key pair a seed derives under `replayKEM`. -/
def keyPair (v : Vector) (seed : Bytes) : Option (KeyPair (replayKEM v)) :=
  ((replayKEM v).keygen seed).map fun (pk, sk) => ⟨pk, sk⟩

/-- `handshake` on the replayed KEM gives the recorded acts, transport keys
and final hash, on both ends, and each end holds the other's static key. -/
def checkHandshake (v : Vector) : Bool :=
  match keyPair v (hex v.initKeySeed), keyPair v (hex v.respKeySeed), v.encs,
      v.acts.getLast? with
  | some si, some sr, [e2, e3, e4], some last =>
    -- The fields are nonce, eKey, e2, e3, e4.
    let σ : Seeds := ⟨hex v.nonce, hex v.ephSeed, hex e2.seed, hex e3.seed, hex e4.seed⟩
    match handshake (replaySuite v) si sr σ with
    | some (i, r, acts) =>
      acts == v.acts.map (hex ·.act) &&
        i.tr.send.key == hex v.initSend && r.tr.recv.key == hex v.initSend &&
        i.tr.recv.key == hex v.respSend && r.tr.send.key == hex v.respSend &&
        i.tr.h == hex last.h && r.tr.h == hex last.h &&
        i.rs.1 == hex v.responderStatic && r.rsClaimed.1 == hex v.initiatorStatic
    | none => false
  | _, _, _, _ => false

/-- The HKDF known answers. -/
def checkHkdf : Bool :=
  hkdfKATs.all fun (salt, ikm, k1, k2) => sha256Ops.hkdf (hex salt) (hex ikm) == (hex k1, hex k2)

/-- The known answers of HKDF with three outputs. -/
def checkHkdf3 : Bool :=
  hkdf3KATs.all fun (salt, ikm, k1, k2, k3) =>
    sha256Hkdf3 (hex salt) (hex ikm) == (hex k1, hex k2, hex k3)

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
#guard checkHkdf3
#guard checkAead
#guard checkAeadTamper
#guard vectors.length == 4
#guard vectors.all checkInit
#guard vectors.all checkId
#guard vectors.all checkActs
#guard vectors.all checkTranscript
#guard vectors.all checkSplit
#guard vectors.all checkMsgs
#guard vectors.all checkHandshake

end PqNoise.Vectors
