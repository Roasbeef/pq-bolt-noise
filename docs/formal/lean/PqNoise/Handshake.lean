import PqNoise.Symmetric

/-!
# The handshake as a state machine indexed by role and stage

`State S r t` is what one end holds: `r` is its role and `t` the last act it
has completed. Each act function takes a state of one role and stage and
returns a state of the next stage, so its type is the call order. For the
initiator

```text
initiator  :                         State S .initiator .start
genAct1    : State S .initiator .start → … → Option (Bytes × State S .initiator .act1)
recvAct2   : State S .initiator .act1  → … → Option (State S .initiator .act2)
genAct3    : State S .initiator .act2  → … → Option (Bytes × State S .initiator .act3)
recvAct4   : State S .initiator .act3  → … → Option (State S .initiator .done)
```

and for the responder `recvAct1`, `genAct2`, `recvAct3`, `genAct4` in the
same way. A call out of order, or by the wrong role, does not type check;
`OutOfOrder.lean` shows this for each case. Each stage's type holds only what
that stage needs: the ephemeral secret key exists only in
`State S .initiator .act1`, the responder's static key is held by the
initiator only from act two on, and the transport ciphers exist only in the
two `.done` types. A failed act returns `none`, and there is then no state to
go on with, where the Go machine moves to a failed step.

The pattern is X1X1psk0+mlkem of the Noise ML-KEM draft, with no pre-message:

```text
-> psk, r, e
<- ekem, s
-> skem, s
<- skem
```

The pre-shared key is the responder's transport id (`transportId`), the
tagged hash of its encoded static key. The initiator is built with only that
id, and `recvAct2` refuses a static key that does not hash to it before act
three is built.

What is not modelled: the error values (every failure is `none`), the
randomness source (each function takes its seeds as arguments, which is how
the Go vectors drive the machine), `RemoteStatic` and the authentication
flags of both ends, and the key checks of `NewInitiator` and `NewResponder`.
Lean values are not linear, so nothing stops a caller from applying `genAct1`
twice to the same state; the Go machine forbids that, and see the README for
this and the other differences.

The functions follow `machine.go` step by step, with the same order of
`mixKeyAndHash`, `mixHash`, `mixKey` and AEAD calls, so that the handshake
hash and the counters are those of the Go code. The vector check runs
`handshake`, all eight act functions, on a KEM that replays the vectors'
recorded KEM outputs and matches the Go acts byte for byte (`checkHandshake`
in `PqNoiseVectors/Check.lean`).
-/

namespace PqNoise

/-- What both ends agree on: the primitives, the version byte and the
protocol name. -/
structure Suite where
  /-- The KEM. -/
  K : KEM
  /-- The AEAD. -/
  A : AEAD
  /-- The hash and key derivation. -/
  H : HashOps
  /-- HKDF with three outputs, for the pre-shared key. -/
  hkdf3 : Hkdf3
  /-- The first byte of every act. -/
  version : UInt8
  /-- The Noise protocol name, as bytes. -/
  name : Bytes

/-- The prologue, `"lightning"`, as in BOLT 8. -/
def prologue : Bytes := "lightning".toUTF8.toList

/-- The length of act one's nonce, `pskNonceSize`. -/
def pskNonceSize : Nat := 16

/-- The tag of the transport id's tagged hash. -/
def transportIdTag : Bytes := "lightning/transport_id".toUTF8.toList

/-- Which end. -/
inductive Role
  | initiator
  | responder
  deriving DecidableEq

/-- The last act an end has completed. -/
inductive Stage
  | start
  | act1
  | act2
  | act3
  | done
  deriving DecidableEq

variable (S : Suite)

/-- What the hash is applied to for the transport id of an encoded key: the
tag's hash twice, then the key. -/
def idInput (pk : Bytes) : Bytes :=
  S.H.hash transportIdTag ++ S.H.hash transportIdTag ++ pk

/-- `transportIDOf`: the transport id of an encoded static key. -/
def transportId (pk : Bytes) : Bytes := S.H.hash (idInput S pk)

/-- A static or ephemeral key pair. -/
structure KeyPair (K : KEM) where
  /-- The public key. -/
  pk : K.PublicKey
  /-- The secret key. -/
  sk : K.SecretKey

/-- The field lengths of act one after the version byte: `r`, `e`, tag. -/
def lens1 : List Nat := [pskNonceSize, S.K.pkSize, macSize]
/-- Act two: `ct`, the encrypted static key, tag. -/
def lens2 : List Nat := [S.K.ctSize, S.K.pkSize + macSize, macSize]
/-- Act three: the encrypted ciphertext, the encrypted static key, tag. -/
def lens3 : List Nat := [S.K.ctSize + macSize, S.K.pkSize + macSize, macSize]
/-- Act four: the encrypted ciphertext, tag. -/
def lens4 : List Nat := [S.K.ctSize + macSize, macSize]

/-- The transport ciphers and the final handshake hash. Only the `.done`
stages hold one. -/
structure Transport where
  /-- Encrypts what this end sends. -/
  send : Cipher
  /-- Decrypts what this end receives. -/
  recv : Cipher
  /-- The final handshake hash. -/
  h : Bytes

/-- The initiator before act one: it knows the responder only by its
transport id. -/
structure IStart where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- The responder's transport id, act one's pre-shared key. -/
  id : Bytes

/-- The initiator after sending act one: it holds its ephemeral secret. -/
structure IAct1 where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- The responder's transport id. -/
  id : Bytes
  /-- The ephemeral secret key. -/
  e : S.K.SecretKey

/-- The initiator after act two: it holds a responder key that hashes to the
transport id, not yet proven, and the ephemeral key is gone. -/
structure IAct2 where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- The responder's static public key, received in act two. -/
  rs : S.K.PublicKey

/-- The initiator after sending act three. -/
structure IAct3 where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- The responder's static public key. -/
  rs : S.K.PublicKey

/-- The initiator after act four, which shows the responder holds its key. -/
structure IDone where
  /-- The transport ciphers and final hash. -/
  tr : Transport
  /-- The responder's static public key. -/
  rs : S.K.PublicKey

/-- The responder before act one. -/
structure RStart where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- This end's own transport id, act one's pre-shared key. -/
  id : Bytes

/-- The responder after act one: it holds the initiator's ephemeral key. -/
structure RAct1 where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K
  /-- The initiator's ephemeral public key. -/
  re : S.K.PublicKey

/-- The responder after sending act two. -/
structure RAct2 where
  /-- The symmetric state. -/
  sym : Sym
  /-- This end's static key pair. -/
  s : KeyPair S.K

/-- The responder after act three: it holds the static key the initiator
claims, not yet proven. -/
structure RAct3 where
  /-- The symmetric state. -/
  sym : Sym
  /-- The static key the initiator claimed in act three. -/
  rs : S.K.PublicKey

/-- The responder after sending act four. Its peer is not authenticated
until a transport message from it decrypts. -/
structure RDone where
  /-- The transport ciphers and final hash. -/
  tr : Transport
  /-- The static key the initiator claimed in act three. -/
  rsClaimed : S.K.PublicKey

/-- The state of one end, indexed by role and the last completed act. -/
abbrev State : Role → Stage → Type
  | .initiator, .start => IStart S
  | .initiator, .act1 => IAct1 S
  | .initiator, .act2 => IAct2 S
  | .initiator, .act3 => IAct3 S
  | .initiator, .done => IDone S
  | .responder, .start => RStart S
  | .responder, .act1 => RAct1 S
  | .responder, .act2 => RAct2 S
  | .responder, .act3 => RAct3 S
  | .responder, .done => RDone S

/-- The symmetric state both ends start from: the protocol name, then the
prologue. -/
def startSym : Sym :=
  (Sym.init S.H S.name).mixHash S.H prologue

/-- `NewInitiator`, for an initiator that knows the responder's transport id
`id` and nothing else about it. -/
def initiator (s : KeyPair S.K) (id : Bytes) : State S .initiator .start :=
  { sym := startSym S, s := s, id := id }

/-- `NewResponder`: the responder computes its own transport id. -/
def responder (s : KeyPair S.K) : State S .responder .start :=
  { sym := startSym S, s := s, id := transportId S (S.K.pkBytes s.pk) }

/-- `mixPSK`: act one's first two tokens, `psk, r`, on either side. The
pre-shared key `id` goes in by `mixKeyAndHash`, then the nonce `r` by
`mixHash` and `mixKey`. -/
def mixPsk (sym : Sym) (id r : Bytes) : Sym :=
  ((sym.mixKeyAndHash S.H S.hkdf3 id).mixHash S.H r).mixKey S.H r

/-- `GenActOne`: `-> psk, r, e`. A nonce of the wrong length fails, where
the Go code's read of 16 bytes would. -/
def genAct1 (st : State S .initiator .start) (nonce eSeed : Bytes) :
    Option (Bytes × State S .initiator .act1) :=
  if nonce.length = pskNonceSize then
    match S.K.keygen eSeed with
    | none => none
    | some (epk, esk) =>
      let r := ((mixPsk S st.sym st.id nonce).mixHash S.H (S.K.pkBytes epk)).encryptAndHash
        S.A.toAeadOps S.H []
      some (buildAct S.version [nonce, S.K.pkBytes epk, r.1],
        { sym := r.2, s := st.s, id := st.id, e := esk })
  else none

/-- `RecvActOne`. No decapsulation: the tag is under a key from the
pre-shared key and the nonce alone. -/
def recvAct1 (st : State S .responder .start) (act : Bytes) :
    Option (State S .responder .act1) :=
  match parseAct S.version (lens1 S) act with
  | some [r, e, c] =>
    match ((mixPsk S st.sym st.id r).mixHash S.H e).decryptAndHash S.A.toAeadOps S.H c with
    | none => none
    | some (_, sym) =>
      match S.K.parsePk e with
      | none => none
      | some re => some { sym := sym, s := st.s, re := re }
  | _ => none

/-- `GenActTwo`: `<- ekem, s`. -/
def genAct2 (st : State S .responder .act1) (encSeed : Bytes) :
    Option (Bytes × State S .responder .act2) :=
  match S.K.encaps st.re encSeed with
  | none => none
  | some (ct, ss) =>
    let r1 := ((st.sym.mixHash S.H ct).mixKey S.H ss).encryptAndHash S.A.toAeadOps S.H
      (S.K.pkBytes st.s.pk)
    let r2 := r1.2.encryptAndHash S.A.toAeadOps S.H []
    some (buildAct S.version [ct, r1.1, r2.1], { sym := r2.2, s := st.s })

/-- `RecvActTwo`. After both tags verify, the static key received must hash
to the transport id this initiator was built with, the check that keeps act
three from going to any other key. -/
def recvAct2 (st : State S .initiator .act1) (act : Bytes) :
    Option (State S .initiator .act2) :=
  match parseAct S.version (lens2 S) act with
  | some [ct, c, t] =>
    match S.K.decaps st.e ct with
    | none => none
    | some ss =>
      match ((st.sym.mixHash S.H ct).mixKey S.H ss).decryptAndHash S.A.toAeadOps S.H c with
      | none => none
      | some (spk, sym) =>
        match sym.decryptAndHash S.A.toAeadOps S.H t with
        | none => none
        | some (_, sym) =>
          if transportId S spk = st.id then
            match S.K.parsePk spk with
            | none => none
            | some rs => some { sym := sym, s := st.s, rs := rs }
          else none
  | _ => none

/-- `GenActThree`: `-> skem, s`. -/
def genAct3 (st : State S .initiator .act2) (encSeed : Bytes) :
    Option (Bytes × State S .initiator .act3) :=
  match S.K.encaps st.rs encSeed with
  | none => none
  | some (ct, ss) =>
    let r1 := st.sym.encryptAndHash S.A.toAeadOps S.H ct
    let r2 := (r1.2.mixKey S.H ss).encryptAndHash S.A.toAeadOps S.H (S.K.pkBytes st.s.pk)
    let r3 := r2.2.encryptAndHash S.A.toAeadOps S.H []
    some (buildAct S.version [r1.1, r2.1, r3.1], { sym := r3.2, s := st.s, rs := st.rs })

/-- `RecvActThree`. -/
def recvAct3 (st : State S .responder .act2) (act : Bytes) :
    Option (State S .responder .act3) :=
  match parseAct S.version (lens3 S) act with
  | some [c1, c2, t] =>
    match st.sym.decryptAndHash S.A.toAeadOps S.H c1 with
    | none => none
    | some (ct, sym) =>
      match S.K.decaps st.s.sk ct with
      | none => none
      | some ss =>
        match (sym.mixKey S.H ss).decryptAndHash S.A.toAeadOps S.H c2 with
        | none => none
        | some (spk, sym) =>
          match sym.decryptAndHash S.A.toAeadOps S.H t with
          | none => none
          | some (_, sym) =>
            match S.K.parsePk spk with
            | none => none
            | some rs => some { sym := sym, rs := rs }
  | _ => none

/-- `GenActFour`: `<- skem`, then the split. -/
def genAct4 (st : State S .responder .act3) (encSeed : Bytes) :
    Option (Bytes × State S .responder .done) :=
  match S.K.encaps st.rs encSeed with
  | none => none
  | some (ct, ss) =>
    let r1 := st.sym.encryptAndHash S.A.toAeadOps S.H ct
    let r2 := (r1.2.mixKey S.H ss).encryptAndHash S.A.toAeadOps S.H []
    let ks := r2.2.split S.H
    some (buildAct S.version [r1.1, r2.1],
      { tr := { send := ks.2, recv := ks.1, h := r2.2.h }, rsClaimed := st.rs })

/-- `RecvActFour`, then the split. -/
def recvAct4 (st : State S .initiator .act3) (act : Bytes) :
    Option (State S .initiator .done) :=
  match parseAct S.version (lens4 S) act with
  | some [c, t] =>
    match st.sym.decryptAndHash S.A.toAeadOps S.H c with
    | none => none
    | some (ct, sym) =>
      match S.K.decaps st.s.sk ct with
      | none => none
      | some ss =>
        match (sym.mixKey S.H ss).decryptAndHash S.A.toAeadOps S.H t with
        | none => none
        | some (_, sym) =>
          let ks := sym.split S.H
          some { tr := { send := ks.1, recv := ks.2, h := sym.h }, rs := st.rs }
  | _ => none

/-- The seeds an honest run draws, in the order the Go code draws them: the
initiator's nonce, ephemeral key seed and act three encapsulation seed, and
the responder's encapsulation seeds for acts two and four. -/
structure Seeds where
  /-- Act one's nonce. -/
  nonce : Bytes
  /-- The ephemeral key seed. -/
  eKey : Bytes
  /-- The encapsulation seed of act two, to the initiator's ephemeral key. -/
  e2 : Bytes
  /-- The encapsulation seed of act three, to the responder's static key. -/
  e3 : Bytes
  /-- The encapsulation seed of act four, to the initiator's static key. -/
  e4 : Bytes

/-- An honest run: both ends, with each act passed straight to the other, and
the initiator built with the responder's transport id. It returns the two
final states and the four acts. -/
def handshake (si sr : KeyPair S.K) (σ : Seeds) :
    Option (State S .initiator .done × State S .responder .done × List Bytes) := do
  let (a1, i1) ← genAct1 S (initiator S si (transportId S (S.K.pkBytes sr.pk))) σ.nonce σ.eKey
  let r1 ← recvAct1 S (responder S sr) a1
  let (a2, r2) ← genAct2 S r1 σ.e2
  let i2 ← recvAct2 S i1 a2
  let (a3, i3) ← genAct3 S i2 σ.e3
  let r3 ← recvAct3 S r2 a3
  let (a4, r4) ← genAct4 S r3 σ.e4
  let i4 ← recvAct4 S i3 a4
  return (i4, r4, [a1, a2, a3, a4])

end PqNoise
