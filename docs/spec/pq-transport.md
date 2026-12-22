# Encrypted and Authenticated Transport with KEMs (X1Kmlkem)

Status: draft 0, 2026-12-07, revised 2026-12-21. Intended as the KEM counterpart of BOLT #8.
Nothing here is deployed, no suite or version byte is assigned, and no
security proof exists (see [Security considerations](#security-considerations)).

The reference implementation is the Go package at the root of this
repository. Where this text and the code disagree, that is a bug in one of
them; the test vectors in `testdata/vectors.json` are the tie-breaker.

## Overview

BOLT #8 authenticates and encrypts the link between two Lightning nodes with
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. Its three acts mix three elliptic
curve Diffie-Hellman results into a chaining key: `es` in act one, `ee` in
act two and `se` in act three. An attacker who records a handshake and
later solves the discrete logarithm problem recovers the transport keys.

A KEM is not a drop-in for Diffie-Hellman. Only the holder of a public key
can be encapsulated to, and only the encapsulating side chooses the secret,
so each Diffie-Hellman token becomes a ciphertext that travels one way.
Post Quantum Noise [1] gives the KEM form of every Noise pattern, and the
Noise ML-KEM draft [5] gives them names, processing rules and test vectors
within the Noise framework. The form of XK is the draft's X1Kmlkem:

    X1Kmlkem:
      <- s
      ...
      -> e, skem
      <- ekem
      -> s
      <- skem

`skem` is a ciphertext encapsulated to the receiver's static key, `ekem` one
encapsulated to the receiver's ephemeral key, and `e` and `s` are KEM public
keys. The `es` of BOLT #8 becomes the initiator's `skem` in act one and
`ee` becomes the responder's `ekem` in act two. The `se` of act three has
no direct replacement: the responder can only encapsulate to the
initiator's static key once it has learned that key, so there is a fourth
act, sent by the responder. The initiator is authenticated only when the
responder reads something it encrypted under keys that include the act
four secret, which is its first transport message.

The paper calls this pattern pqXK (Figure 2 of [1]) and has the two tokens of
the first message in the other order, `skem, e`. This document follows the
draft; [ADR-002](../adr/002-noise-draft-x1kmlkem.md) says why.

Everything else is kept from BOLT #8: the prologue, the HKDF and SHA-256
key schedule, ChaCha20-Poly1305 with BOLT #8's nonce encoding, the version
byte at the start of each act, the length-prefixed transport framing and
the key rotation every 1000 messages.

## Table of contents

- [Conventions](#conventions)
- [KEM requirements](#kem-requirements)
- [Suites](#suites)
- [Hybrid KEMs](#hybrid-kems)
- [Cryptographic functions](#cryptographic-functions)
- [Handshake state](#handshake-state)
- [Handshake initialization](#handshake-initialization)
- [Act One](#act-one)
- [Act Two](#act-two)
- [Act Three](#act-three)
- [Act Four](#act-four)
- [Authentication](#authentication)
- [Decapsulation failures](#decapsulation-failures)
- [Transport messages](#transport-messages)
- [Key rotation](#key-rotation)
- [Act sizes](#act-sizes)
- [Randomness](#randomness)
- [Security considerations](#security-considerations)
- [Choices the source does not settle](#choices-the-source-does-not-settle)
- [Differences from BOLT #8](#differences-from-bolt-8)
- [Not yet specified](#not-yet-specified)
- [Test vectors](#test-vectors)
- [References](#references)

## Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in
RFC 2119.

- `||` is concatenation of byte strings.
- `P` is the length in bytes of a public key of the suite's KEM, and `C`
  the length of a ciphertext.
- `zero` is a zero-length byte string.
- The *initiator* opens the connection and knows the responder's static
  public key in advance. The *responder* accepts it.
- *Abort* means: stop the handshake, discard all handshake state, and close
  the connection, without sending anything further.

## KEM requirements

A suite's KEM is three algorithms.

- `KeyGen() -> (pk, sk)`
- `Encaps(pk) -> (ct, ss)`
- `Decaps(sk, ct) -> ss`

A KEM used with this protocol:

- MUST be IND-CCA secure. The static keys answer `Decaps` on ciphertexts
  chosen by anyone who can open a connection. A hybrid of
  [Hybrid KEMs](#hybrid-kems) is not IND-CCA as a whole, since its secret is
  a concatenation; for it the requirement is on the ML-KEM half, and
  [Security considerations](#security-considerations) says why that is enough
  for the keys. Post Quantum Noise's theorems
  use IND-CCA for the static KEMs and IND-CCA with a single decapsulation
  query (IND-1CCA) for the ephemeral KEM [1, Section 4.2]. This protocol
  uses one KEM for both, so IND-CCA covers both.
- MUST produce a shared secret `ss` of a fixed length of at least 32 bytes.
  A single KEM gives 32 bytes. A hybrid of the Noise ML-KEM draft gives its
  halves' secrets concatenated, which `MixKey` takes whole.
- MUST have fixed-length public keys and ciphertexts. Acts have no length
  prefix; their lengths follow from `P` and `C`.

`Decaps` MAY fail explicitly (for example on a ciphertext that is not a
valid curve point) or implicitly, by returning a pseudo-random secret
unrelated to any honest one, as ML-KEM does.
[Decapsulation failures](#decapsulation-failures) says how both are
handled.

The reference implementation takes the KEM as its own Go interface `KEM`,
which is `kem.Scheme` of [pq-sphinx](https://github.com/Roasbeef/pq-sphinx)
with a shared secret of any fixed length in place of pq-sphinx's 32 bytes.
`FromScheme` adapts any `kem.Scheme`, and the package `hybrid` holds the
hybrids of [Hybrid KEMs](#hybrid-kems). The handshake never names a scheme
or branches on one.

## Suites

A *suite* fixes what both ends must agree on:

| Parameter | Meaning |
|---|---|
| `version` | The first byte of every act. |
| KEM | The scheme every key and ciphertext belongs to, which fixes `P` and `C`. |

The protocol name of a suite is

    protocolName = "Noise_X1Kmlkem_" || kem_name || "_ChaChaPoly_SHA256"

where `kem_name` is the KEM's name as the reference implementation's
`KEM.Name` returns it, with every `-` removed, for example
`Noise_X1Kmlkem_MLKEM768_ChaChaPoly_SHA256` or
`Noise_X1Kmlkem_MLKEM768+P521packed_ChaChaPoly_SHA256`. The KEM name is
part of the protocol name so that two suites never derive the same keys. No
two schemes of the reference implementation give the same name.

The Noise ML-KEM draft defines the pattern for `MLKEM768` and `MLKEM1024`,
alone or followed by a Diffie-Hellman function as in `MLKEM768+P521`. With
those two KEMs alone the handshake is the draft's. The hybrids
`MLKEM768+P521packed` and `MLKEM1024+P521packed` are built the draft's way
but encode P-521 points differently, so they carry a name of their own.
Every other KEM, including the hybrids of pq-sphinx, which order and combine
their halves differently from the draft, is an extension by this document.

## Hybrid KEMs

A hybrid follows the Noise ML-KEM draft: ML-KEM first, then a
Diffie-Hellman function `DH`, with nothing combined.

- A public key is the ML-KEM public key followed by the DH public key.
- `Encaps(pk)` encapsulates to the ML-KEM half, giving `(ct1, ss1)`, and
  generates a fresh DH key pair `(epk, esk)`. The ciphertext is
  `ct1 || epk` and the shared secret is `ss1 || DH(esk, pk_dh)`.
- `Decaps(sk, ct)` decapsulates the ML-KEM half, giving `ss1`, and returns
  `ss1 || DH(sk_dh, epk)`. If `epk` is not a valid DH public key,
  decapsulation fails explicitly.

The secret reaches the keys only through `MixKey`, after the ciphertext has
been hashed into `h`. There is no combiner of the kind pq-sphinx uses, and the
ciphertext is not an input to `HKDF`.

**P521packed.** The DH function is NIST P-521 [6] with points in the packed
form of libp521 [7]: 66 bytes, the big-endian x coordinate in the low 521
bits and the parity of y in the top bit, with the six bits between them
zero. A public key that is not in this form, whose x is not below the field
prime, or that is not on the curve is invalid. The DH output is the shared
point in the same 66-byte form. A secret key is 66 bytes, taken from 66
random bytes by clearing every bit above the lowest 521. A value that is
zero or not below the group order fails key generation or encapsulation,
and so the act; for uniform bytes that has probability below 2^-262.

The draft's `P521` sends the x coordinate alone in the same 66 bytes and
uses it alone as the DH output (RFC 6090). An x-only key is the packed form
with the parity bit clear, so the two encodings have the same size. Keeping
the parity makes the secret depend on the whole point: a key negated in
transit gives a different secret. The two are not interoperable, which is
why these suites carry the name `P521packed`.

| Hybrid | Public key | Ciphertext | Shared secret |
|---|---:|---:|---:|
| `MLKEM768+P521packed` | 1,184 + 66 = 1,250 | 1,088 + 66 = 1,154 | 32 + 66 = 98 |
| `MLKEM1024+P521packed` | 1,568 + 66 = 1,634 | 1,568 + 66 = 1,634 | 32 + 66 = 98 |

**Open.** No suite is assigned and no version byte is reserved. The
reference implementation takes the version and the KEM as parameters, and
its test vectors use version 1 as a placeholder. A version other than 0
makes a BOLT #8 node fail on the first byte of act one, as BOLT #8 requires
of an unknown version, and lets a node that speaks both protocols tell them
apart from the first byte.

## Cryptographic functions

These are BOLT #8's, unchanged.

- `SHA256(data)`: SHA-256.
- `HKDF(salt, ikm)`: HKDF-SHA256 [RFC 5869] with `info` of zero length,
  returning 64 bytes cut into two 32-byte halves.
- `encryptWithAD(k, n, ad, plaintext)`: ChaCha20-Poly1305 (IETF variant)
  under key `k` with the 96-bit nonce made of 32 zero bits followed by the
  64-bit counter `n` in little-endian, and associated data `ad`. The output
  is the ciphertext with its 16-byte tag.
- `decryptWithAD(k, n, ad, ciphertext)`: the inverse, failing if the tag
  does not verify.

## Handshake state

Each end holds:

- `ck`: the chaining key, 32 bytes, the accumulated hash of every KEM
  shared secret.
- `h`: the handshake hash, 32 bytes, the accumulated hash of every public
  key, ciphertext and handshake AEAD output sent and received.
- `temp_k1`, `temp_k2`, `temp_k3`: the intermediate keys, each 32 bytes,
  used to encrypt within the handshake.
- `s`: its static key pair. `e`: the initiator's ephemeral key pair.
- `rs`: the peer's static public key. `re`: the initiator's ephemeral
  public key, held by the responder.

`temp_k1` is used once (nonce 0). `temp_k2` is used four times (nonces 0 to
3) across acts two, three and four. `temp_k3` is used once (nonce 0).

## Handshake initialization

Both ends:

1. `h = SHA256(protocolName)`
2. `ck = h`
3. `h = SHA256(h || prologue)`, where `prologue` is the ASCII string
   `lightning`.
4. `h = SHA256(h || rs.pub)` (initiator) or `h = SHA256(h || s.pub)`
   (responder): the responder's static public key, as encoded on the wire.

Every protocol name this document defines is longer than 32 bytes, so the
hash in step 1 is also what the Noise framework prescribes.

## Act One

    -> e, skem

Sent from initiator to responder.

    version (1) || e.pub (P) || ct (C) || c (16)        1 + P + C + 16 bytes

The initiator:

1. `e = KeyGen()`
2. `h = SHA256(h || e.pub)`
3. `(ct, ss) = Encaps(rs)`
4. `h = SHA256(h || ct)`
5. `ck, temp_k1 = HKDF(ck, ss)`
6. `c = encryptWithAD(temp_k1, 0, h, zero)`
7. `h = SHA256(h || c)`
8. Sends `version || e.pub || ct || c`.

The responder:

1. MUST read exactly `1 + P + C + 16` bytes, and abort if the connection
   ends first.
2. Parses them as `version`, `e`, `ct`, `c`.
3. MUST abort if `version` is not the suite's version.
4. `h = SHA256(h || e)`, with `e` as received.
5. `h = SHA256(h || ct)`
6. `ss = Decaps(s.priv, ct)`. MUST abort if it fails; see
   [Decapsulation failures](#decapsulation-failures).
7. `ck, temp_k1 = HKDF(ck, ss)`
8. `decryptWithAD(temp_k1, 0, h, c)`. MUST abort if the tag does not
   verify. This fails if the initiator used a different static key for the
   responder, a different protocol name or prologue, or if any byte of the
   act changed in transit.
9. `h = SHA256(h || c)`
10. Parses `e` as a public key into `re`, and MUST abort if it is not a
    valid key. Parsing after step 8 means that every change to `e` in
    transit fails as a tag failure; a key that verifies but does not parse
    can only come from the party that made the tag.

A successful act one shows the responder that the initiator knew its static
public key, and nothing about who the initiator is.

## Act Two

    <- ekem

Sent from responder to initiator.

    version (1) || ct (C) || c (16)                     1 + C + 16 bytes

The responder:

1. `(ct, ss) = Encaps(re)`
2. `h = SHA256(h || ct)`
3. `ck, temp_k2 = HKDF(ck, ss)`
4. `c = encryptWithAD(temp_k2, 0, h, zero)`
5. `h = SHA256(h || c)`
6. Sends `version || ct || c`.

The initiator:

1. MUST read exactly `1 + C + 16` bytes.
2. Parses them as `version`, `ct`, `c`, and MUST abort if `version` is not
   the suite's version.
3. `h = SHA256(h || ct)`
4. `ss = Decaps(e.priv, ct)`. MUST abort if it fails.
5. `ck, temp_k2 = HKDF(ck, ss)`
6. `decryptWithAD(temp_k2, 0, h, c)`. MUST abort if the tag does not
   verify.
7. `h = SHA256(h || c)`
8. SHOULD erase `e.priv`; it has no further use.

## Act Three

    -> s

Sent from initiator to responder.

    version (1) || c (P + 16) || t (16)                 1 + P + 16 + 16 bytes

The initiator:

1. `c = encryptWithAD(temp_k2, 1, h, s.pub)`
2. `h = SHA256(h || c)`
3. `t = encryptWithAD(temp_k2, 2, h, zero)`
4. `h = SHA256(h || t)`
5. Sends `version || c || t`.

The responder:

1. MUST read exactly `1 + P + 32` bytes.
2. Parses them as `version`, `c`, `t`, and MUST abort if `version` is not
   the suite's version.
3. `rs = decryptWithAD(temp_k2, 1, h, c)`. MUST abort if the tag does not
   verify.
4. `h = SHA256(h || c)`
5. `decryptWithAD(temp_k2, 2, h, t)`. MUST abort if the tag does not verify.
6. `h = SHA256(h || t)`
7. MUST abort if `rs` is not a valid public key.

After act three, `rs` is the key the initiator *claims*. See
[Authentication](#authentication).

## Act Four

    <- skem

Sent from responder to initiator.

    version (1) || c (C + 16) || t (16)                 1 + C + 16 + 16 bytes

The responder:

1. `(ct, ss) = Encaps(rs)`
2. `c = encryptWithAD(temp_k2, 3, h, ct)`
3. `h = SHA256(h || c)`
4. `ck, temp_k3 = HKDF(ck, ss)`
5. `t = encryptWithAD(temp_k3, 0, h, zero)`
6. `h = SHA256(h || t)`
7. Sends `version || c || t`.
8. `rk, sk = HKDF(ck, zero)`: `rk` decrypts what the initiator sends and
   `sk` encrypts what the responder sends. `rn = 0`, `sn = 0`,
   `rck = sck = ck`.

The responder MAY send transport messages immediately after act four, in
the same flight, subject to [Authentication](#authentication). This is how
its `init` message reaches the initiator with no extra delay.

The initiator:

1. MUST read exactly `1 + C + 32` bytes.
2. Parses them as `version`, `c`, `t`, and MUST abort if `version` is not
   the suite's version.
3. `ct = decryptWithAD(temp_k2, 3, h, c)`. MUST abort if the tag does not
   verify.
4. `h = SHA256(h || c)`
5. `ss = Decaps(s.priv, ct)`. MUST abort if it fails.
6. `ck, temp_k3 = HKDF(ck, ss)`
7. `decryptWithAD(temp_k3, 0, h, t)`. MUST abort if the tag does not
   verify.
8. `h = SHA256(h || t)`
9. `sk, rk = HKDF(ck, zero)`: `sk` encrypts what the initiator sends and
   `rk` decrypts what the responder sends. `sn = 0`, `rn = 0`,
   `sck = rck = ck`.

The ciphertext in act four is encrypted because Post Quantum Noise encrypts
every static-key ciphertext sent once a key exists [1, Section 2.1,
Algorithm 1]. It costs the 16 bytes of its tag.

## Authentication

**Responder.** An initiator that has processed act two has authenticated the
responder. The tag of act two is under `temp_k2`, which depends on the
secret encapsulated to the responder's static key in act one; producing it
needs that secret, so needs the responder's static private key. This
matches stage 2 for responder authenticity in Post Quantum Noise's
analysis of pqXK [1, Table 2]. The initiator MUST NOT send act three before
act two has verified.

**Initiator.** A responder that has processed act three has learned the
initiator's claimed static key and nothing more: act three is encrypted
under keys an impostor that ran acts one and three itself also holds. The
initiator is authenticated only when the responder has decrypted data that
the initiator encrypted under a key derived from the act four secret,
which only the holder of the claimed static private key can decapsulate.
That is the length header of the initiator's first transport message. This
matches stage 5 for initiator authenticity in [1, Table 2].

Until it has decrypted the header of the initiator's first transport
message, a responder:

- MUST NOT treat `rs` as the identity of its peer: it MUST NOT associate the
  connection with that node, act on channels, gossip or payments of that
  node, or report the node as connected.
- MUST NOT send anything it would not send to any peer that claims `rs`.
  It MAY send its `init` message. Such messages are encrypted under keys
  that an impostor cannot derive while the claimed initiator's static key
  stays secret, but they are not forward-secret against an impostor: the
  ProVerif model finds that an attacker who ran the initiator's side itself
  and later obtains that static key reads them (see
  [Security considerations](#security-considerations)).

The initiator MUST send a transport message after act four, since nothing
else authenticates it. Its `init` message (BOLT #1) serves.

A responder MUST abort if the first transport message does not decrypt.

## Decapsulation failures

If `Decaps` fails explicitly at any step above, the reader MUST abort exactly
as it does when a tag fails to verify. A KEM that rejects implicitly gives a
secret that makes the next tag fail, so both kinds of KEM end in the same
abort and the peer observes the same thing: the connection closes with
nothing sent.

A reader MUST NOT continue past a failed `Decaps` with an empty or default
secret. In act one the chaining key before `Decaps` depends only on public
values, so a reader that continued with a fixed secret would accept a tag
anyone can compute.

The two failures differ in timing (an explicit failure skips the AEAD). That
reveals only whether a ciphertext was invalid in the KEM's explicit sense,
which its sender already knows, since validity of a curve point does not
depend on the receiver's secret. This is argued, not measured.

## Transport messages

Unchanged from BOLT #8, and restated here. After the split, each message of
length `l` bytes, `l <= 65535`, is sent as

    lc = encryptWithAD(sk, sn, zero, l as a 2-byte big-endian integer)   18 bytes
    sn = sn + 1, then rotate if sn = 1000
    c  = encryptWithAD(sk, sn, zero, m)                                   l + 16 bytes
    sn = sn + 1, then rotate if sn = 1000

and the bytes on the wire are `lc || c`. The receiver reads 18 bytes,
decrypts the length with `rk` and `rn`, increments `rn` and rotates if
needed, reads `l + 16` bytes, decrypts the message, increments `rn` and
rotates if needed. A receiver MUST close the connection if either tag fails.

## Key rotation

Unchanged from BOLT #8. When a nonce reaches 1000 after an increment, the
key `k` with chaining key `ck` is replaced:

    ck', k' = HKDF(ck, k)
    n = 0

where `ck` is `sck` for the sending key and `rck` for the receiving key, and
`ck'` replaces it. Each message uses two nonces, so a key covers 500
messages.

## Act sizes

Printed by `make sizes` (`go run ./cmd/actsize`), which calls the same
functions the handshake uses:

| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | Total |
|---|---:|---:|---:|---:|---:|---:|---:|
| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - | 166 |
| ML-KEM-512 | 800 | 768 | 1,585 | 785 | 833 | 801 | 4,004 |
| ML-KEM-768 | 1,184 | 1,088 | 2,289 | 1,105 | 1,217 | 1,121 | 5,732 |
| ML-KEM-1024 | 1,568 | 1,568 | 3,153 | 1,585 | 1,601 | 1,601 | 7,940 |
| Kaiburr-1792 | 2,720 | 3,072 | 5,809 | 3,089 | 2,753 | 3,105 | 14,756 |
| Kaiburr-4608 | 6,944 | 7,296 | 14,257 | 7,313 | 6,977 | 7,329 | 35,876 |
| Kaiburr-6144 | 9,248 | 9,600 | 18,865 | 9,617 | 9,281 | 9,633 | 47,396 |
| DHKEM-secp256k1 | 33 | 33 | 83 | 50 | 66 | 66 | 265 |
| DHKEM-secp384k1 | 48 | 48 | 113 | 65 | 81 | 81 | 340 |
| DHKEM-P521 | 67 | 67 | 151 | 84 | 100 | 100 | 435 |
| DHKEM-secp256k1+ML-KEM-768 | 1,217 | 1,121 | 2,355 | 1,138 | 1,250 | 1,154 | 5,897 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 2,385 | 1,153 | 1,265 | 1,169 | 5,972 |
| DHKEM-secp384k1+ML-KEM-1024 | 1,616 | 1,616 | 3,249 | 1,633 | 1,649 | 1,649 | 8,180 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 2,423 | 1,172 | 1,284 | 1,188 | 6,067 |
| DHKEM-P521+ML-KEM-1024 | 1,635 | 1,635 | 3,287 | 1,652 | 1,668 | 1,668 | 8,275 |
| ML-KEM-768+P521packed | 1,250 | 1,154 | 2,421 | 1,171 | 1,283 | 1,187 | 6,062 |
| ML-KEM-1024+P521packed | 1,634 | 1,634 | 3,285 | 1,651 | 1,667 | 1,667 | 8,270 |

In total the four acts are `4 + 3C + 2P + 96` bytes. The DHKEM-only rows are
classical and are listed for comparison; they give no protection against a
quantum attacker.

## Randomness

Every `Encaps` and `KeyGen` above draws fresh randomness. Post Quantum Noise
recommends static-ephemeral entropy combination (SEEC): mixing a long-term
secret into that randomness, so that outputs stay unpredictable if either
the secret or the fresh randomness is good [1, Section 2.2]. Without it,
its analysis of pqXK reaches some confidentiality goals later in the
handshake and drops others [1, Table 2].

An implementation SHOULD derive the randomness for `Encaps` and `KeyGen`
through a SEEC construction keyed by a long-term secret that is used for
nothing else. The choice is local: it changes nothing on the wire, and a
peer cannot tell whether it is used. The reference implementation takes its
randomness as an `io.Reader` and provides `SEECReader`, which for each read
draws 32 fresh bytes `r` and returns
`HKDF-SHA256(salt = seec_key, ikm = r, info = "pq-bolt-noise seec")`. That
construction is argued in a comment, not proven.

## Security considerations

Nothing about this protocol's security is proven. What exists:

**The source pattern has a computational analysis.** Post Quantum Noise
proves its patterns secure in a modified fACCE model, assuming IND-CCA
KEMs, a pseudorandom hash object, a secure AEAD and a SEEC scheme [1,
Section 4]. This document departs from the paper's generated pseudocode for
pqXK in the ways listed under
[Choices the source does not settle](#choices-the-source-does-not-settle),
and nobody has checked that the proof carries over to those choices.

**A symbolic model checks the protocol as written here.** The ProVerif model
in [docs/formal/proverif](../formal/proverif/README.md) treats the KEM, the
hashes and the AEAD as ideal primitives and messages as terms. In it,
against an attacker who controls the network and can run either role under
keys of its own, ProVerif reports true for: injective agreement for
responder authentication after act two; injective agreement for initiator
authentication when the responder reads the first transport message;
secrecy of a message sent each way between the two honest keys; forward
secrecy of those messages after both static keys are given to the attacker,
for the responder's message only in a session whose initiator it has
authenticated; and, as an equivalence, that an active attacker cannot tell
which of two initiators connected. Deliberately broken variants fail the
matching queries. A result in that model says nothing about a quantum
attacker or about the real primitives, and is not a proof.

**Further formal work covers narrower or adjacent questions.** None of it
is a proof that this protocol is secure. A Lean model of the handshake
([docs/formal/lean](../formal/lean/README.md)) proves functional
statements over abstract primitives: both ends agree after an honest run
given KEM round trips, two different sets of acts with the same final hash
imply a named hash collision, the version bytes are not hashed, an altered
act is accepted only through a named hash collision or AEAD forgery, and
the transport nonce and rekey schedule hold; it states no security
property. An EasyCrypt proof
([docs/formal/easycrypt](../formal/easycrypt/README.md)) shows, for
classical adversaries and one session on each side, that the initiator's
transport keys cannot be told from random while the responder's static
ML-KEM key is secret, under ML-KEM's IND-CCA security and two assumptions on
HKDF, with the responder's Diffie-Hellman key given to the adversary; it
says nothing about authentication, forward secrecy or the responder's keys,
and its own page lists which suites it applies to. A joint ProVerif model
([docs/formal/proverif/shared-key](../formal/proverif/shared-key/README.md))
uses one static KEM key for this handshake and pq-sphinx's onion and finds
no cross-protocol attack in the symbolic model; the computational question
is open. As a limit of these analyses and not a rule of this document:
because the responder may send transport messages in the same flight as
act four, a key indistinguishability statement can hold only up to the
initiator's acceptance, before either transport key has encrypted
anything, so a full analysis of this protocol has to be a channel-security
statement.

**The responder's first flight is not forward-secret against an impostor.**
The model finds this, and it follows from the pattern: a message the
responder sends before it has authenticated the initiator is protected only
by the claimed initiator's static key. This is why
[Authentication](#authentication) limits what may be sent before that point.

**Hybrids.** A hybrid is meant to keep the keys secret if either half holds.
For the draft-format hybrids of [Hybrid KEMs](#hybrid-kems), the
concatenated secret is not an IND-CCA KEM by itself: a ciphertext that reuses
an honest ML-KEM half with another DH half decapsulates to a secret that
shares its first 32 bytes. What protects the keys is that `HKDF` keyed by an
unknown 32-byte prefix of its input keying material behaves as a PRF in the
rest. The EasyCrypt proof in the repository makes that the assumption and
gives the adversary the responder's DH secret key, so its result rests on
the ML-KEM half alone. That the P-521 half keeps the keys secret if ML-KEM is
broken is argued, not proven; it would need a Diffie-Hellman assumption.
pq-sphinx's hybrids combine their halves with a PRF over both ciphertexts,
and their "either half" property is prose in the pq-sphinx specification.

**Denial of service.** Act one costs the responder one decapsulation and is
`1 + P + C + 16` bytes before anything is authenticated: 2,289 bytes for
ML-KEM-768. No cheaper first act or cookie is specified.

## Choices the source does not settle

Post Quantum Noise fixes the pattern but its prose and its generated
pseudocode for pqXK (Algorithm 16 of [1]) disagree or are silent on several
points. This document chooses as follows. Each choice is a wire-format
decision recorded in [ADR-001](../adr/001-pqxk-four-acts.md), and the first in
[ADR-002](../adr/002-noise-draft-x1kmlkem.md).

| Point | This document | Algorithm 16 | Reason |
|---|---|---|---|
| Order in act one | `e`, then `skem`, as in the Noise ML-KEM draft [5]. | `skem`, then `e`. | The draft has vectors and other implementations to check against. Both fields are hashed before the tag in either order. |
| `e` in act one | Sent in the clear and hashed, as the Noise framework does and as the paper's prose says ("except the ephemeral key shares"). | Appended to the payload and encrypted under `temp_k1`. | Same size either way, since a tag is sent in both. Hiding `e` protects nothing that the act one secret does not already protect. |
| `s` and the payload in act three | Two AEAD calls, `s` then an empty payload, as Noise and BOLT #8 do. | One AEAD call over `s` and the payload. | Keeps BOLT #8's act three layout. Costs 16 bytes. |
| End of act four | A tag under `temp_k3`, then the split, as Noise and BOLT #8 do. | The session keys come straight from the final secret and the first payload is under the responder's session key. | Keeps one `MixKey` and one `Split` rule for every act. Act four is the same size as Algorithm 16's fourth message with an empty payload; the responder's first message then follows in its own BOLT #8 frame. |
| Pre-known key and prologue | Both hashed into `h` before act one. | Neither is hashed. | The paper's prose (Section 2.1) and BOLT #8 both hash them. |
| KEMs per role | One KEM for ephemeral and static keys. | Allows three different KEMs. | One scheme to implement and audit. |
| Randomness hardening | SEEC recommended, not required, and local. | Every algorithm uses SEEC. | The paper leaves the instantiation to the implementer, and nothing on the wire depends on it. |
| Algorithm 16's receive function for message two | Not followed. | Decrypts the `ekem` ciphertext under `temp_k1`, though its own send function and Algorithm 1 send it in the clear. | Taken to be an error in the generated pseudocode. |

## Differences from BOLT #8

| | BOLT #8 | This document |
|---|---|---|
| Protocol name | `Noise_XK_secp256k1_ChaChaPoly_SHA256` | `Noise_X1Kmlkem_<kem>_ChaChaPoly_SHA256` |
| Acts | three | four |
| Act one | `e`, `es` | `e`, `skem` |
| Act two | `e`, `ee` | `ekem` (the responder has no ephemeral key) |
| Act three | `s`, `se` | `s` |
| Act four | none | `skem` |
| Initiator authenticated | after act three | after its first transport message |
| Version byte | 0 | not assigned; vectors use 1 |
| Act sizes | 50, 50, 66 | `1+P+C+16`, `1+C+16`, `1+P+32`, `1+C+32` |
| Hash, KDF, AEAD, nonces, framing, rotation | as BOLT #8 | unchanged |

## Not yet specified

- Which suite is mandatory, and its version byte. Tied to the same open
  decision in pq-sphinx.
- Whether the transport static key is also the onion key of pq-sphinx, or a
  second key.
- How the responder's static key reaches the initiator outside gossip: a
  node URI carrying the whole key, or a hash of it.
- How a node that speaks both BOLT #8 and this protocol chooses between
  them.

## Test vectors

`testdata/vectors.json` holds one complete handshake for each of ML-KEM-768,
DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768 and
ML-KEM-768+P521packed. Each lists the KEM,
the version, the protocol name, the seeds the static keys are derived from,
the static public keys, the seeds that SHAKE-256 expands into each side's
randomness (the initiator draws its ephemeral key seed and then the
encapsulation seed of act one; the responder draws the encapsulation seeds of acts
two and four), the ephemeral key seed and public key, every encapsulation
(the key, the seed, the ciphertext and the shared secret of acts one, two
and four), `ck` and `h` after initialization and after each act, the
four acts, both transport keys, and transport messages: the responder's
first message, then the initiator's messages 0, 1, 500, 501, 1000 and 1001
of 1002 copies of `hello`, which cross both key rotations. The transport
layer also reproduces BOLT #8's own message encryption vectors.

`testdata/noise-mlkem-draft.json` holds four of the Noise ML-KEM draft's own
X1Kmlkem vectors: ML-KEM-768 and ML-KEM-1024 alone, `MLKEM768+P521` and
`MLKEM1024+P521`. They use BLAKE2s or SHA-256, another prologue and
non-empty payloads, three use AES-GCM, and the two hybrids use the draft's
x-only P-521, so they are not handshakes of this protocol. The hybrid
vectors are reproduced with the reference implementation's `hybrid`
construction over a test-only x-only P-521, which checks the order of the
halves and the concatenation of the secrets. The reference implementation's tests reproduce
them with a separate implementation of the pattern, and check that the
separate implementation and this one agree when given this protocol's
parameters.

The vectors exercise the KEM through its deterministic, seeded algorithms
(`DeriveKeyPair` and `Encapsulate` with a seed), which the reference
implementation's `kem.Scheme` exposes.

## References

1. Yawning Angel, Benjamin Dowling, Andreas Hülsing, Peter Schwabe, Florian
   Weber. Post Quantum Noise. eprint 2022/539,
   https://eprint.iacr.org/2022/539. Notes on what was read:
   [docs/raw/2026-12-07-pq-noise-paper.md](../raw/2026-12-07-pq-noise-paper.md).
2. BOLT #8: Encrypted and Authenticated Transport,
   https://github.com/lightning/bolts/blob/master/08-transport.md.
3. Trevor Perrin. The Noise Protocol Framework,
   https://noiseprotocol.org/noise.html.
4. pq-sphinx, KEM Sphinx for Lightning,
   https://github.com/Roasbeef/pq-sphinx.
5. ML-KEM for the Noise Protocol Framework, early draft,
   https://github.com/noiseprotocol/noise_update/blob/main/NoiseMLKEM.md.
   Read at the commit named in
   [docs/raw/2026-12-21-noise-mlkem-draft.md](../raw/2026-12-21-noise-mlkem-draft.md).
6. NIST. Digital Signature Standard (DSS), FIPS 186-5, Section 6, and
   Recommendations for Discrete Logarithm-Based Cryptography, SP 800-186:
   the curve P-521.
7. libp521, https://github.com/Roasbeef/libp521. The packed encoding is
   `PublicKey.SerializePacked`, and the shared secret is
   `PrivateKey.ECDH`, added at commit 88cba29.
