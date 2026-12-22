# The handshake in Lean

A Lean 4 model of the X1X1psk0+mlkem handshake of `machine.go`, `id.go`,
`cipher.go` and `transport.go`, with its state as a type indexed by role and
stage, and machine-checked proofs of five properties: correctness,
transcript agreement, rejection of altered acts, the initiator's transport
id check, and the transport nonce and rekey schedule. The whole honest
handshake, on a KEM that replays the recorded outputs, and the transport
encryption are also run on the real primitives and checked against
`testdata/vectors.json`.

Lean `v4.36.0`, no Mathlib, no dependencies. `make lean` from the repository
root checks that the generated data file is current and runs `lake build`;
it is not part of `make check`. Two builds from an empty `.lake` took
15.56 and 24.77 seconds of wall time on 2026-12-21.

Nothing here is a security proof. The theorems are functional statements
about a model with abstract primitives: correctness, agreement and
rejection. Where a property depends on a primitive behaving well, the
theorem does not assume it does: it names the specific collision or forgery
it would take for the property to fail.

## The pattern

```text
-> psk, r, e
<- ekem, s
-> skem, s
<- skem
```

There is no pre-message. Both ends start from the hash of the protocol name
and the prologue. The pre-shared key is the responder's transport id,
`SHA256(SHA256(tag) ‖ SHA256(tag) ‖ static key)` with the tag
`"lightning/transport_id"` (`transportId`). The initiator is built with only
that id (`initiator S s id`), and the responder computes its own
(`responder S s`). `psk` is Noise's `MixKeyAndHash` (`Sym.mixKeyAndHash`, on
a three-output HKDF `Hkdf3`), and `r` is a 16-byte nonce sent in the clear,
absorbed by `mixHash` and then `mixKey`. Act two carries the responder's
static key, encrypted, and the initiator's reader refuses it unless it
hashes to the id it was built with.

## Layout

| File | What it holds |
|---|---|
| `PqNoise/Prims.lean` | `KEM` (with public key encoding and its laws), `CorrectKEM`, `HashOps`, `AeadOps`, `AEAD` (two laws), `Collides`. |
| `PqNoise/Cipher.lean` | `Cipher`: key, salt, counter; `advance` and `rotate`; the schedule theorems. |
| `PqNoise/Symmetric.lean` | `Sym`: `mixHash`, `mixKey`, `mixKeyAndHash`, `encryptAndHash`, `decryptAndHash`, `split`; `Hkdf3`; `chain` and `chain_eq`; act framing `parseAct` and `buildAct`. |
| `PqNoise/Handshake.lean` | `Suite`, `Role`, `Stage`, `State`, `transportId`, `mixPsk`, the eight act functions, `handshake`. |
| `PqNoise/OutOfOrder.lean` | Calls out of order, each checked with `#guard_msgs` to be a type error. |
| `PqNoise/Correctness.lean` | `handshake_agrees`, `handshake_agrees_correct`. |
| `PqNoise/Transcript.lean` | `transcript`, `pskHash`, `recvAct2_id`, `peer_of_id`, `handshake_transcript`, `handshake_transcript_peers`, `transcript_binds`, `transcript_version`. |
| `PqNoise/Tamper.lean` | `recvAct1_altered` to `recvAct4_altered`, the named-hypothesis forms, `recvAct2_wrong_id`. |
| `PqNoise/Transport.lean` | `writeMsg`, `readMsg`, `writeAll_cipher`, `readMsg_writeMsg`. |
| `PqNoise/Hybrid.lean` | The hybrid KEM over this `KEM`, `hybrid_roundTrips`, `handshake_agrees_hybrid`. |
| `PqNoise/Axioms.lean` | `#print axioms` for every headline theorem, pinned with `#guard_msgs`. |
| `PqNoiseHarness/` | Executable SHA-256, HMAC, HKDF with two and three outputs, and ChaCha20-Poly1305, and the model's `HashOps`, `Hkdf3` and `AeadOps` built from them. |
| `PqNoiseVectors/` | `Data.lean`, generated; `Check.lean`, the `#guard`s. |
| `gen/main.go` | Writes `Data.lean` from `testdata/vectors.json`. |

## The indexed state

`State S r t` is what one end holds, for role `r` and `t` the last act it
completed (`.start`, `.act1`, `.act2`, `.act3`, `.done`). Each of the ten
combinations is its own structure, holding only what that stage needs. The
act functions have the call order in their types:

| Initiator | Responder |
|---|---|
| `genAct1 : State S .initiator .start → … → Option (Bytes × State S .initiator .act1)` | `recvAct1 : State S .responder .start → Bytes → Option (State S .responder .act1)` |
| `recvAct2 : State S .initiator .act1 → Bytes → Option (State S .initiator .act2)` | `genAct2 : State S .responder .act1 → … → Option (Bytes × State S .responder .act2)` |
| `genAct3 : State S .initiator .act2 → … → Option (Bytes × State S .initiator .act3)` | `recvAct3 : State S .responder .act2 → Bytes → Option (State S .responder .act3)` |
| `recvAct4 : State S .initiator .act3 → Bytes → Option (State S .initiator .done)` | `genAct4 : State S .responder .act3 → … → Option (Bytes × State S .responder .done)` |

The transport ciphers are fields of the two `.done` structures and of no
other. The ephemeral secret key is a field of `State S .initiator .act1`
only, so it is gone from the type once act two has been read. The
initiator's states before act two hold the transport id and no responder
key; the key is a field from `State S .initiator .act2` on.
`OutOfOrder.lean` holds nine calls out of order (skipping an act, repeating
an act's stage, running the other role's act) and four field accesses
(transport keys before act four on either side, the responder's key before
act two, the ephemeral key after act two). Each is wrapped in `#guard_msgs`
with the exact error Lean gives, so the file builds only if every one is
rejected. It also shows the two `.done` types do hold their ciphers.

The act functions follow `machine.go` call for call: the same order of
`mixKeyAndHash`, `mixHash`, `mixKey` and AEAD calls, the same counters, the
version byte checked, the transport id compared after act two's tags, and
the ephemeral and static keys parsed after the tags, as the Go code does.
The vector check runs all eight act functions against the Go code's acts
(below). Where the model differs on purpose: every failure is `none`, with
no distinction between `ErrActSize`, `ErrVersion`, `ErrAuth` and
`ErrTransportID`; seeds and the nonce are arguments, where the Go code reads
them from one `io.Reader`, and `genAct1` returns `none` for a nonce that is
not 16 bytes, where the Go read of 16 bytes would fail; `parseAct` checks the
version and the length together, where the Go code checks the length first.

## What is proven

Every theorem below is proven with no `sorry` and no axiom beyond Lean's
standard ones. `Axioms.lean` pins the list: none uses more than `propext`
and `Quot.sound`, except `message_ops`, which also uses `Classical.choice`
through `omega`.

### Correctness

`handshake_agrees`: for any `KEM`, any `AEAD` satisfying `AEAD.Correct`,
any `HashOps` and any `Hkdf3`, if the nonce is 16 bytes (`hn`), the
ephemeral key derives, and the three encapsulations of an honest run
succeed and each round trips, then `handshake` returns two final states with
the initiator's sending cipher equal to the responder's receiving cipher and
the other way round, the same final handshake hash on both ends, the
initiator's real static key at the responder, and the responder's real
static key at the initiator, which the initiator learned in act two from
the transport id alone. The round trips are named hypotheses: `rt2` for act
two's encapsulation to the initiator's ephemeral key, `rt3` for act three's
to the responder's static key, `rt4` for act four's to the initiator's
static key. Act one has no encapsulation. For ML-KEM, and so for every
hybrid the Go code defines, these are the events a decapsulation failure
bound covers, which is not proven here.

`handshake_agrees_correct` drops the round trip hypotheses for a
`CorrectKEM` whose keys come from `keygen`. pq-sphinx's `KemDH.lean` shows a
Diffie-Hellman KEM over an abstract group is one; that proof is not copied
here.

`handshake_agrees_hybrid` is the conditional form for `hybrid KA KB comb`,
built as `kem.NewHybrid` builds it (keys, seeds and ciphertexts
concatenated, the seed split at the first scheme's size, any combiner), with
the six per-half round trips as hypotheses. The hybrid's encoding laws are
proven, not assumed. So the theorem covers every shape the Go vectors use:
a single KEM, pq-sphinx's DH-first hybrids, and the draft's ML-KEM-first
hybrid with `concatComb`.

The AEAD laws used are `enc_length` (a ciphertext is the plaintext plus 16
bytes), a field of `AEAD`, and `AEAD.Correct` (decryption inverts
encryption), a hypothesis of the theorems that need it. Both hold of
ChaCha20-Poly1305. `AEAD.Correct` is a hypothesis rather than a field so that
the vector check can build a `Suite` on the harness's executable
ChaCha20-Poly1305, about which it is not proved. Nothing is assumed of the
hash or the HKDF: the initiator's id check passes in an honest run because
both ends hash the same bytes.

### Transcript agreement

`transcript S id acts` is the hash of the protocol name chained over the
prologue, `pskHash` of the transport id (the second HKDF output that
`mixKeyAndHash` absorbs), and every field of the four acts after their
version bytes. The responder's static key is not absorbed in the clear; act
two's encryption of it is a field like any other.

`handshake_transcript`: in any run `handshake` completes, both ends' final
handshake hash equals `transcript` of the responder's transport id and the
four acts sent, and the acts are well formed. It also says the initiator
ends with the responder's real static key, or two inputs of the transport id
hash collide (`idInput` of the bytes the initiator received against
`idInput` of the responder's encoded key). No hypothesis is needed beyond
the run completing.

`handshake_transcript_peers`: under the hypotheses of `handshake_agrees`,
the run completes, both final hashes are the transcript, the initiator ends
with the responder's real static key, and the responder ends with the key
the initiator claimed in act three, which is the initiator's real key. The
responder's half needs the AEAD and round trip hypotheses: without them, the
key the responder decrypts from act three is not determined.

`transcript_binds`: two lists of four well-formed acts with equal
transcripts under the same transport id are equal, or an input to the hash
in one transcript's chain collides with an input in the other's. The
collision is between named inputs of these two chains, so it is an event
about these transcripts and not the trivially true statement that SHA-256
has collisions somewhere.

`transcript_version`: the four version bytes are not absorbed; changing them
leaves the transcript as it was. This matches BOLT 8, and every reader
rejects an unknown version before hashing, but the final hash is a function
of every byte except the version bytes, not of every byte.

### Altered acts

For each act, take a receiver state and an act `a` it accepts, for instance
the honest act, which `Correctness.lean` shows is accepted. The theorems say
what it takes for the same state to accept any other act `a'`.

| Act | Theorem | If `a' ≠ a` is accepted, then |
|---|---|---|
| One | `recvAct1_altered` | `Collision1`: after the pre-shared key, the hash of `h ‖ r'` or of `H(h ‖ r') ‖ e'` collides with the one from `a`; or `Forgery1`: the AEAD accepted act `a'`'s tag at a (key, counter, associated data, ciphertext) query other than `a`'s. |
| Two | `recvAct2_altered` | `Collision2`: the hash of `h ‖ ct'` collides with the one from `a`; or `Forgery2`: the AEAD accepted a different query for the encrypted static key, or, that field being unchanged, for the tag. |
| Three | `recvAct3_altered` | `Forgery3`: the AEAD accepted a different query for the encrypted ciphertext, or, that being unchanged, for the encrypted static key, or, both being unchanged, for the tag. |
| Four | `recvAct4_altered` | `Forgery4`: the same for the encrypted ciphertext and the tag under `temp_k4`. |

Acts three and four need no hash event because every field after the
version byte is an AEAD ciphertext opened under the receiver's own key and
associated data. Acts one and two have fields in the clear (the nonce, the
ephemeral key, act two's ciphertext), which reach the AEAD only through the
hash.

`recvAct1_rejects` to `recvAct4_rejects` restate these with the absence of
the events as named hypotheses (`NoCollision1`, `Authentic1`, and so on):
under them, a receiver that accepts `a` returns `none` on every other act.
`set_ne` shows that changing one byte to a different value gives a different
act, so this covers every single altered byte. `alter_version` shows a
changed version byte is rejected with no hypothesis.

The authenticity hypothesis is stated about the specific queries of the two
acts, not as a law of `AEAD`. A universal law ("no ciphertext but the honest
one opens") is false of every real AEAD, since anyone can encrypt under any
key, and contradicts `AEAD.Correct`, which would make every theorem built on it
vacuous. With `a` the honest act, `Forgery*` is the event an INT-CTXT bound
covers: a ciphertext accepted under a key and associated data for which the
honest sender produced a different one, or none. Using that bound needs the
receiver's key to be unknown to whoever altered the act. For act one it is
not: the key comes from the transport id and the nonce, both public, so
anyone who knows the id can build an act one that `recvAct1` accepts, and
`recvAct1_altered` says only that a changed act one is a different AEAD
query. For the later acts the bound rests on the secrecy of the KEM shared
secrets. That is a computational argument and is not made here.

### The transport id check

`recvAct2_id`: whatever act two the initiator accepts, the static key it ends
with is parsed from bytes whose `transportId` is the id it was built with.
`recvAct2_wrong_id` is the same check as a rejection: if act two's encrypted
static key decrypts to bytes whose transport id differs from the
initiator's, `recvAct2` returns `none`, however the tags verify. This is the
check that keeps act three, which carries the initiator's static key, from
being encrypted to a key the initiator did not ask for. `peer_of_id` turns
the id equality into key equality or a named collision of the id hash, which
`handshake_transcript` uses. None of this says the responder is
authenticated after act two; in the Go code that happens after act four, and
the model has no authentication flag.

### Nonces and rekeying

`Cipher.advanceN_eq`: after `m` operations on a cipher whose counter starts
at zero, the key and salt are those of `m / 1000` rotations and the counter
is `m % 1000`. From it, `nonce_lt` (the counter stays below 1000),
`nonce_ne` (two different operations in the same key epoch use different
counters), `advance_rotates` (the key rotates after exactly the operations
whose count is a multiple of 1000) and `advance_keeps_key` (and at no other).
`writeAll_cipher`: after `k` messages the sending cipher has done `2k`
operations, and `message_ops`: message `i` uses operations `2i` and `2i + 1`,
both in epoch `i / 500`. So one key covers 500 messages, as the spec says.
"The same key" means the same epoch; two epochs whose keys are equal bytes,
which would take a cycle in HKDF, are not excluded.

`readMsg_writeMsg`: what a cipher writes, the same cipher reads back, for a
message of at most 65535 bytes. `transport_both_ways` applies it to both
directions given the cipher equalities of `handshake_agrees`.

## What is checked against the Go code

`PqNoiseVectors/Check.lean` runs the model's own functions on executable
SHA-256, HKDF-SHA256 with two and with three outputs, and ChaCha20-Poly1305
(`PqNoiseHarness/`) and compares them with `testdata/vectors.json`, for all
four vectors (ML-KEM-768, DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768,
ML-KEM-768+P521packed):

| Check | Model function | Against |
|---|---|---|
| `checkInit` | `Sym.init`, `startSym` | initial `ck` and `h`, after the name and the prologue |
| `checkId` | `transportId` of the responder's static key | `responder_transport_id` |
| `checkActs` | `parseAct`, `chain` over each act's fields, with `pskHash` before act one's | `h` before and after each act |
| `checkTranscript` | `transcript` | final `h` |
| `checkSplit` | `Sym.split` | both transport keys |
| `checkMsgs` | `writeMsg`, `writeAll` of 1002 messages | responder message 0; initiator messages 0, 1, 500, 501, 1000, 1001 |
| `checkHandshake` | `handshake`: all eight act functions, both ends, on `replayKEM`, the initiator built from the transport id it computes | the four acts byte for byte; both transport keys and the final `h` on both ends; each end's peer key |

The messages cross both key rotations, so they check `Cipher.advance`,
`Cipher.rotate` and the nonce encoding against the Go code. The harness is
itself checked against SHA-256 and HMAC known answers (copied with
`Sha256.lean` from pq-sphinx), and against HKDF (two and three outputs) and
ChaCha20-Poly1305 answers that `gen/main.go` computes with
`golang.org/x/crypto`, with plaintexts on each side of the 16- and 64-byte
block boundaries, plus a check that every single-byte change to a sealed
message fails to open.

The KEM is not run on the Lean side. Each vector records every output the Go
KEM gave in its run: the static and ephemeral key seeds with their public
keys, and for each of the three encapsulations (acts two, three and four)
the public key, seed, ciphertext and shared secret. `replayKEM` answers from
that record (a secret key is its key seed) and fails on any call not in it,
so `checkHandshake` passes only if the model makes the same KEM calls as
`machine.go`, each seed slot paired with the same key, and computes the same
acts from the answers: every chaining key, every AEAD tag, the encrypted
static keys of acts two and three, and the encrypted ciphertexts of acts
three and four. What it does not show is that the KEM's answers are right;
`TestVectors` checks the record against the Go KEM, and the seeds against
SHAKE-256.

## Call orders: Go and the types

Every act method of `Machine` calls `expect(role, step)` before doing
anything, and every transport method checks the transport step, so the Go
machine rejects every out-of-order act at run time with `ErrState`.
`TestOutOfOrder` exercises all eleven calls, both roles, at every step. No
call order was found that the Go machine permits and the types forbid,
other than in the sense that a Go caller can write any call and learn of the
error at run time, where the Lean caller cannot write it.

The differences run the other way: the types permit things the Go machine
forbids.

* **Reuse.** Lean values are not linear. A caller can apply `genAct1` twice
  to one `State S .initiator .start`, or `recvAct1` to one responder state
  with two different acts. The Go machine advances its step and refuses the
  second call. Two act ones from the same state with different nonces and
  seeds are harmless; reuse with the same nonce would make act one's tag
  twice under one key and nonce, which the spec rules out.
* **Constructors.** The stage structures' constructors are public, so a
  caller can build a `State S .initiator .act3` directly without running the
  acts, including one whose responder key matches no transport id. The Go
  machine's fields are unexported.
* **The peers.** The initiator's states from `.act2` on hold the responder's
  key as a plain field, and the responder's `.act3` and `.done` states hold
  the claimed initiator key the same way. The Go machine hides both behind
  `RemoteStatic`, which fails for the initiator until act four has been read
  and for the responder until a transport header has decrypted. The types do
  not model either gate.
* **Header and body.** `readMsg` reads a whole message. The Go machine's
  split `ReadHeader` and `ReadBody`, and their order check, are not modelled.

## Checks that the checks bite

Each row was a single change in a copy of this directory, followed by a
build, run on 2026-12-21 against the model as it stands. Every change but
one failed the build; the tree here is unchanged. "Fails at" names the
errors the build reported. A proof that fails stops the build before the
vector check, so a row that fails in a proof does not say whether the vector
check would also have caught it.

| Change | Fails at |
|---|---|
| One byte of act one's ephemeral key in `Data.lean` | `checkActs`, `checkTranscript`, `checkHandshake` |
| Act one's version byte in `Data.lean` | `checkActs`, `checkHandshake`; not `checkTranscript`, since `transcript` ignores version bytes, as `transcript_version` says |
| One digit of the recorded transport id in `Data.lean` | `checkId`, `checkActs`, `checkTranscript`; not `checkHandshake`, which computes the id itself |
| One digit of the recorded nonce in `Data.lean` | `checkHandshake` |
| One digit of a recorded shared secret in `Data.lean` | `checkHandshake` |
| One digit of a recorded encapsulation seed in `Data.lean` | nothing, as expected: the run and the replay table read the same field, and the seeds are checked on the Go side |
| `transportIdTag`'s hash used once instead of twice | `checkId`, `checkHandshake` |
| `recvAct2`'s transport id check replaced by `True` | `recvAct2_id` proof |
| The responder's act one reader absorbing the nonce by `mixHash` alone, with no `mixKeyAndHash` or `mixKey` | `act1_ok` |
| `genAct1`'s nonce length check replaced by `True` | `act1_ok` |
| `mixKeyAndHash`'s second and third outputs swapped | `recvAct1_h`, `genAct1_h` |
| `mixKey`'s two outputs swapped | `checkHandshake` only; every theorem still holds |
| Act two decapsulated with the static key | `act2_ok` |
| Act three's static key encrypted without `mixKey` of the shared secret | `act3_ok` |
| Act three sending the responder's key instead of the initiator's | `act3_ok` |
| The third HKDF output computed with counter byte 4 | `checkHkdf3` |
| `split` outputs swapped | `checkSplit`, `checkMsgs`, `checkHandshake` |
| `rotate` outputs swapped | `checkMsgs` |
| `rotationInterval` set to 999 | `message_ops` proof |
| `advance` rotating at 1001 | `advanceN_eq` proof |
| `mixHash` absorbing `data ‖ h` | `startSym_h` and the other transcript proofs |
| The version check removed from `parseAct` | `build_of_parseAct` proof, the first to use it |
| One out-of-order example made legal | its `#guard_msgs` |
| One extra line in `Data.lean` | the staleness check of `make lean`, its `go run` and `diff` step run against the changed copy |

## Not proven, not modelled

* Any security property. The theorems above say nothing about an attacker
  who knows keys, about secrecy, about the protection the pre-shared key is
  meant to give against a peer that does not know the transport id, or about
  the probability of the events they name.
* KEM correctness for ML-KEM, so the conditional theorems carry round trip
  hypotheses for every encapsulation that uses it.
* The handshake nonce use stated in the spec (`temp_k1` at nonce 0,
  `temp_k2` and `temp_k3` at nonces 0 to 2, `temp_k4` at nonce 0). The model
  computes the counters as the Go code does, but no theorem states them.
* SEEC, the key checks of `NewInitiator` and `NewResponder`, the error
  values, the `io.Reader` randomness, both ends' authentication flags and
  `RemoteStatic`, and `net.Conn` framing.
* The size limit in `WriteMessage`: `writeMsg` does not refuse a message over
  65535 bytes, and `readMsg_writeMsg` assumes the limit instead.
