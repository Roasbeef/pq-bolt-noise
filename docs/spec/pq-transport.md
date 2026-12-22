# Encrypted and Authenticated Transport with KEMs (X1X1psk0+mlkem)

Status: draft 1, 2026-12-21. Draft 0 (2026-12-07) used `X1Kmlkem`.
Intended as the KEM counterpart of BOLT #8. Nothing here is deployed, no
version byte is assigned, and no security proof exists (see [Security
considerations](#security-considerations)).

The reference implementation is the Go package at the root of this
repository. Where this text and the code disagree, that is a bug in one of
them; the test vectors in `testdata/vectors.json` are the tie-breaker.

## Overview

BOLT #8 authenticates and encrypts the link between two Lightning nodes with
`Noise_XK_secp256k1_ChaChaPoly_SHA256`. Its three acts mix three elliptic
curve Diffie-Hellman results into a chaining key. An attacker who records a
handshake and later solves the discrete logarithm problem recovers the
transport keys.

A KEM is not a drop-in for Diffie-Hellman. Only the holder of a public key
can be encapsulated to, and only the encapsulating side chooses the secret,
so each Diffie-Hellman token becomes a ciphertext that travels one way.
Post Quantum Noise [1] gives the KEM form of every Noise pattern, and the
Noise ML-KEM draft [5] gives them names, processing rules and test vectors
within the Noise framework.

The KEM form of XK needs the responder's whole static key before act one,
since act one encapsulates to it. In BOLT #8 that key is 33 bytes and goes
in a node URI. A KEM key is 1,250 bytes for the mandatory suite, too large
for one. This protocol therefore uses the draft's `X1X1mlkem`, in which the
responder sends its static key in act two, with the `psk0` modifier:

    X1X1psk0+mlkem:
      -> psk, r, e
      <- ekem, s
      -> skem, s
      <- skem

The pre-shared key is the responder's [transport id](#transport-id), the
32-byte tagged hash of its static key, and it is all the initiator needs.
`r` is a 16-byte random nonce that the draft adds after every `psk`. `skem`
is a ciphertext encapsulated to the receiver's static key, `ekem` one
encapsulated to the receiver's ephemeral key, and `e` and `s` are KEM public
keys.

The transport id is not a secret, and the pre-shared key authenticates
nobody. It does two things. A peer that does not know the id fails act one,
and the responder sends it nothing, so a scan of the network learns no
static key, as with BOLT #8. And the initiator checks the static key of act
two against the id before act three, which carries its own static key,
encrypted under a secret only the holder of the responder's static key can
recover. The responder is authenticated by act four, and the initiator by
its first transport message.

The tokens are those of the paper's pqXX (Figure 2 of [1]) with the
pre-shared key added. [ADR-005](../adr/005-connect-by-node-id.md) records
why this pattern replaced `X1Kmlkem`.

Everything else is kept from BOLT #8: the prologue, the HKDF and SHA-256
key schedule, ChaCha20-Poly1305 with BOLT #8's nonce encoding, the version
byte at the start of each act, the length-prefixed transport framing and
the key rotation every 1000 messages.

## Table of contents

- [Conventions](#conventions)
- [KEM requirements](#kem-requirements)
- [Suites](#suites)
- [Hybrid KEMs](#hybrid-kems)
- [Transport id](#transport-id)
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
- [Choices this document makes](#choices-this-document-makes)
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
- The *initiator* opens the connection and knows the responder's transport
  id in advance. The *responder* accepts it.
- *Abort* means: stop the handshake, discard all handshake state, and close
  the connection, without sending anything further.

## KEM requirements

A suite's KEM is three algorithms.

- `KeyGen() -> (pk, sk)`
- `Encaps(pk) -> (ct, ss)`
- `Decaps(sk, ct) -> ss`

A KEM used with this protocol:

- MUST be IND-CCA secure. The static keys answer `Decaps` on ciphertexts
  chosen by anyone who knows the transport id. A hybrid of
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

    protocolName = "Noise_X1X1psk0+mlkem_" || kem_name || "_ChaChaPoly_SHA256"

where `kem_name` is the KEM's name as the reference implementation's
`KEM.Name` returns it, with every `-` removed, for example
`Noise_X1X1psk0+mlkem_MLKEM768_ChaChaPoly_SHA256` or
`Noise_X1X1psk0+mlkem_MLKEM768+P521packed_ChaChaPoly_SHA256`. The KEM name is
part of the protocol name so that two suites never derive the same keys. No
two schemes of the reference implementation give the same name.

The Noise ML-KEM draft defines the pattern for `MLKEM768` and `MLKEM1024`,
alone or followed by a Diffie-Hellman function as in `MLKEM768+P521`. With
those two KEMs alone the handshake is the draft's. The hybrids
`MLKEM768+P521packed` and `MLKEM1024+P521packed` are built the draft's way
but encode P-521 points differently, so they carry a name of their own.
Every other KEM, including the hybrids of pq-sphinx, which order and combine
their halves differently from the draft, is an extension by this document.

The mandatory suite is `ML-KEM-768+P521packed`
([ADR-004](../adr/004-mandatory-hybrid-separate-keys.md)): every
implementation MUST support it. Other suites are optional.

**Open.** No version byte is reserved. The reference implementation takes
the version and the KEM as parameters, and its test vectors use version 1 as
a placeholder. A version other than 0 makes a BOLT #8 node fail on the first
byte of act one, as BOLT #8 requires of an unknown version, and lets a node
that speaks both protocols tell them apart from the first byte.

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

## Transport id

A node's *transport id* is the tagged hash, as BIP 340 defines it, of its
static public key as encoded on the wire:

    tag          = SHA256("lightning/transport_id")
    transport_id = SHA256(tag || tag || s.pub)

It is 32 bytes. It is what an initiator needs to connect, and it is the
pre-shared key of act one. A node URI carries it in hex in place of BOLT
#8's public key:

    <transport_id in hex>@host:port

The id is not a secret. For a node with a `node_announcement`, anyone can
compute it from the static key the announcement carries. It names one
static key: a node that replaces its static key has a new transport id, and
URIs with the old one stop working.

What the id gives, and what it does not:

- A peer that does not know the id fails act one, and the responder sends
  it nothing. Without the id, a scan reveals neither the responder's static
  key nor that it speaks this protocol beyond accepting TCP connections.
- Knowing the id shows nothing about who the initiator is, and since the id
  is public for an announced node, it authenticates nobody.
- The initiator compares the static key of act two with the id. A key that
  matches is the one the URI names, but act two does not show that the peer
  holds its private key; act four does.

## Cryptographic functions

These are BOLT #8's, with Noise's three-output form of `HKDF` added for the
pre-shared key.

- `SHA256(data)`: SHA-256.
- `HKDF(salt, ikm)`: HKDF-SHA256 [RFC 5869] with `info` of zero length,
  returning 64 bytes cut into two 32-byte halves.
- `HKDF3(salt, ikm)`: the same, returning 96 bytes cut into three 32-byte
  parts. Its first two parts are those of `HKDF(salt, ikm)`.
- `encryptWithAD(k, n, ad, plaintext)`: ChaCha20-Poly1305 (IETF variant)
  under key `k` with the 96-bit nonce made of 32 zero bits followed by the
  64-bit counter `n` in little-endian, and associated data `ad`. The output
  is the ciphertext with its 16-byte tag.
- `decryptWithAD(k, n, ad, ciphertext)`: the inverse, failing if the tag
  does not verify.

## Handshake state

Each end holds:

- `ck`: the chaining key, 32 bytes, the accumulated hash of the pre-shared
  key, the nonce `r` and every KEM shared secret.
- `h`: the handshake hash, 32 bytes, the accumulated hash of every public
  key, ciphertext, nonce and handshake AEAD output sent and received.
- `temp_k1` to `temp_k4`: the intermediate keys, each 32 bytes, used to
  encrypt within the handshake.
- `id`: the responder's transport id.
- `s`: its static key pair. `e`: the initiator's ephemeral key pair.
- `rs`: the peer's static public key. `re`: the initiator's ephemeral
  public key, held by the responder.

`temp_k1` is used once (nonce 0), in act one. `temp_k2` is used three times
(nonces 0 to 2) across acts two and three. `temp_k3` is used three times
(nonces 0 to 2) across acts three and four. `temp_k4` is used once (nonce
0), in act four.

## Handshake initialization

Both ends:

1. `h = SHA256(protocolName)`
2. `ck = h`
3. `h = SHA256(h || prologue)`, where `prologue` is the ASCII string
   `lightning`.
4. `id` is the transport id the initiator was given, or for the responder
   the transport id of `s.pub`.

Every protocol name this document defines is longer than 32 bytes, so the
hash in step 1 is also what the Noise framework prescribes. The pattern has
no pre-message, so nothing else is hashed before act one.

## Act One

    -> psk, r, e

Sent from initiator to responder.

    version (1) || r (16) || e.pub (P) || c (16)        1 + 16 + P + 16 bytes

The initiator:

1. `ck, temp_h, temp_k0 = HKDF3(ck, id)` and `h = SHA256(h || temp_h)`.
   `temp_k0` is replaced in step 4 before it encrypts anything.
2. `r` = 16 random bytes.
3. `h = SHA256(h || r)`
4. `ck, temp_k1 = HKDF(ck, r)`
5. `e = KeyGen()`
6. `h = SHA256(h || e.pub)`
7. `c = encryptWithAD(temp_k1, 0, h, zero)`
8. `h = SHA256(h || c)`
9. Sends `version || r || e.pub || c`.

The responder:

1. MUST read exactly `1 + 16 + P + 16` bytes, and abort if the connection
   ends first.
2. Parses them as `version`, `r`, `e`, `c`.
3. MUST abort if `version` is not the suite's version.
4. Steps 1, 3 and 4 of the initiator, with its own `id` and the `r`
   received.
5. `h = SHA256(h || e)`, with `e` as received.
6. `decryptWithAD(temp_k1, 0, h, c)`. MUST abort if the tag does not
   verify. This fails if the initiator used a different transport id, a
   different protocol name or prologue, or if any byte of the act changed
   in transit. On this failure the responder MUST NOT send anything.
7. `h = SHA256(h || c)`
8. Parses `e` as a public key into `re`, and MUST abort if it is not a
   valid key. Parsing after step 6 means that every change to `e` in
   transit fails as a tag failure; a key that verifies but does not parse
   can only come from the party that made the tag.

A successful act one shows the responder that the initiator knew its
transport id, and nothing about who the initiator is. Act one costs the
responder two `HKDF` calls, hashes and one AEAD check, and no `Decaps`.

## Act Two

    <- ekem, s

Sent from responder to initiator.

    version (1) || ct (C) || c (P + 16) || t (16)       1 + C + P + 16 + 16 bytes

The responder:

1. `(ct, ss) = Encaps(re)`
2. `h = SHA256(h || ct)`
3. `ck, temp_k2 = HKDF(ck, ss)`
4. `c = encryptWithAD(temp_k2, 0, h, s.pub)`
5. `h = SHA256(h || c)`
6. `t = encryptWithAD(temp_k2, 1, h, zero)`
7. `h = SHA256(h || t)`
8. Sends `version || ct || c || t`.

The initiator:

1. MUST read exactly `1 + C + P + 32` bytes.
2. Parses them as `version`, `ct`, `c`, `t`, and MUST abort if `version` is
   not the suite's version.
3. `h = SHA256(h || ct)`
4. `ss = Decaps(e.priv, ct)`. MUST abort if it fails; see
   [Decapsulation failures](#decapsulation-failures).
5. `ck, temp_k2 = HKDF(ck, ss)`
6. `rs = decryptWithAD(temp_k2, 0, h, c)`. MUST abort if the tag does not
   verify.
7. `h = SHA256(h || c)`
8. `decryptWithAD(temp_k2, 1, h, t)`. MUST abort if the tag does not
   verify.
9. `h = SHA256(h || t)`
10. SHOULD erase `e.priv`; it has no further use.
11. MUST abort if the transport id of `rs` is not `id`. The initiator MUST
    NOT send act three, which carries its static key, unless this check
    passed.
12. MUST abort if `rs` is not a valid public key.

The responder's static key is encrypted under `temp_k2`, which only the two
ends of this connection can derive, so a passive observer does not learn
it.

## Act Three

    -> skem, s

Sent from initiator to responder.

    version (1) || c1 (C + 16) || c2 (P + 16) || t (16) 1 + C + P + 48 bytes

The initiator:

1. `(ct, ss) = Encaps(rs)`
2. `c1 = encryptWithAD(temp_k2, 2, h, ct)`
3. `h = SHA256(h || c1)`
4. `ck, temp_k3 = HKDF(ck, ss)`
5. `c2 = encryptWithAD(temp_k3, 0, h, s.pub)`
6. `h = SHA256(h || c2)`
7. `t = encryptWithAD(temp_k3, 1, h, zero)`
8. `h = SHA256(h || t)`
9. Sends `version || c1 || c2 || t`.

The responder:

1. MUST read exactly `1 + C + P + 48` bytes.
2. Parses them as `version`, `c1`, `c2`, `t`, and MUST abort if `version`
   is not the suite's version.
3. `ct = decryptWithAD(temp_k2, 2, h, c1)`. MUST abort if the tag does not
   verify.
4. `h = SHA256(h || c1)`
5. `ss = Decaps(s.priv, ct)`. MUST abort if it fails.
6. `ck, temp_k3 = HKDF(ck, ss)`
7. `rs = decryptWithAD(temp_k3, 0, h, c2)`. MUST abort if the tag does not
   verify.
8. `h = SHA256(h || c2)`
9. `decryptWithAD(temp_k3, 1, h, t)`. MUST abort if the tag does not verify.
10. `h = SHA256(h || t)`
11. MUST abort if `rs` is not a valid public key.

After act three, `rs` is the key the initiator *claims*. See
[Authentication](#authentication).

## Act Four

    <- skem

Sent from responder to initiator.

    version (1) || c (C + 16) || t (16)                 1 + C + 16 + 16 bytes

The responder:

1. `(ct, ss) = Encaps(rs)`
2. `c = encryptWithAD(temp_k3, 2, h, ct)`
3. `h = SHA256(h || c)`
4. `ck, temp_k4 = HKDF(ck, ss)`
5. `t = encryptWithAD(temp_k4, 0, h, zero)`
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
3. `ct = decryptWithAD(temp_k3, 2, h, c)`. MUST abort if the tag does not
   verify.
4. `h = SHA256(h || c)`
5. `ss = Decaps(s.priv, ct)`. MUST abort if it fails.
6. `ck, temp_k4 = HKDF(ck, ss)`
7. `decryptWithAD(temp_k4, 0, h, t)`. MUST abort if the tag does not
   verify.
8. `h = SHA256(h || t)`
9. `sk, rk = HKDF(ck, zero)`: `sk` encrypts what the initiator sends and
   `rk` decrypts what the responder sends. `sn = 0`, `rn = 0`,
   `sck = rck = ck`.

## Authentication

**Responder.** An initiator that has processed act four has authenticated
the responder. Act four is encrypted under `temp_k3`, which depends on the
secret the initiator encapsulated to `rs` in act three; producing it needs
that secret, so needs the private key of `rs`, and `rs` is the key the
transport id names.

Act two authenticates nobody: anyone who knows the responder's public key
can send act two with it. The initiator therefore MUST NOT treat `rs` as
its peer's identity before act four has verified. It MAY send act three
before that, since act three's static key is encrypted under `temp_k3` and
only the holder of the private key of `rs` can read it. That is why the
check of step 11 of act two must come before act three: without it, an
attacker who knows the transport id answers act one with a key of its own
and reads the initiator's static key in act three.

**Initiator.** A responder that has processed act three has learned the
initiator's claimed static key and nothing more: anyone who has seen the
responder's static key can encapsulate to it and claim any static key. The
initiator is authenticated only when the responder has decrypted data that
the initiator encrypted under a key derived from the act four secret, which
only the holder of the claimed static private key can decapsulate. That is
the length header of the initiator's first transport message.

Until it has decrypted the header of the initiator's first transport
message, a responder:

- MUST NOT treat `rs` as the identity of its peer: it MUST NOT associate the
  connection with that node, act on channels, gossip or payments of that
  node, or report the node as connected.
- MAY send its `init` message, and MUST NOT send any other. BOLT #1 already
  requires a node to wait for its peer's `init` before it sends anything
  else. That `init` is encrypted under keys that an impostor cannot derive
  while the claimed initiator's static key stays secret, but it is not
  forward-secret against an impostor: the ProVerif model finds that an
  attacker who ran the initiator's side itself and later obtains that static
  key reads it (see [Security considerations](#security-considerations)).

The initiator MUST send a transport message after act four, since nothing
else authenticates it. Its `init` message (BOLT #1) serves.

A responder MUST abort if the first transport message does not decrypt.

How a peer's static key maps to its Lightning node id is outside this
document. A node learns its peer's node id from a signed record, such as a
`node_announcement` that carries the static key, and checks it only after
the side whose key it is has been authenticated as above.

## Decapsulation failures

If `Decaps` fails explicitly at any step above, the reader MUST abort exactly
as it does when a tag fails to verify. A KEM that rejects implicitly gives a
secret that makes the next tag fail, so both kinds of KEM end in the same
abort and the peer observes the same thing: the connection closes with
nothing sent.

A reader MUST NOT continue past a failed `Decaps` with an empty or default
secret. After act one the chaining key depends only on public values (the
protocol name, the transport id and act one), so an initiator that continued
in act two with a fixed secret would accept a tag anyone who knows the id
can compute.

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
| ML-KEM-512 | 800 | 768 | 833 | 1,601 | 1,617 | 801 | 4,852 |
| ML-KEM-768 | 1,184 | 1,088 | 1,217 | 2,305 | 2,321 | 1,121 | 6,964 |
| ML-KEM-1024 | 1,568 | 1,568 | 1,601 | 3,169 | 3,185 | 1,601 | 9,556 |
| Kaiburr-1792 | 2,720 | 3,072 | 2,753 | 5,825 | 5,841 | 3,105 | 17,524 |
| Kaiburr-4608 | 6,944 | 7,296 | 6,977 | 14,273 | 14,289 | 7,329 | 42,868 |
| Kaiburr-6144 | 9,248 | 9,600 | 9,281 | 18,881 | 18,897 | 9,633 | 56,692 |
| DHKEM-secp256k1 | 33 | 33 | 66 | 99 | 115 | 66 | 346 |
| DHKEM-secp384k1 | 48 | 48 | 81 | 129 | 145 | 81 | 436 |
| DHKEM-P521 | 67 | 67 | 100 | 167 | 183 | 100 | 550 |
| DHKEM-secp256k1+ML-KEM-768 | 1,217 | 1,121 | 1,250 | 2,371 | 2,387 | 1,154 | 7,162 |
| DHKEM-secp384k1+ML-KEM-768 | 1,232 | 1,136 | 1,265 | 2,401 | 2,417 | 1,169 | 7,252 |
| DHKEM-secp384k1+ML-KEM-1024 | 1,616 | 1,616 | 1,649 | 3,265 | 3,281 | 1,649 | 9,844 |
| DHKEM-P521+ML-KEM-768 | 1,251 | 1,155 | 1,284 | 2,439 | 2,455 | 1,188 | 7,366 |
| DHKEM-P521+ML-KEM-1024 | 1,635 | 1,635 | 1,668 | 3,303 | 3,319 | 1,668 | 9,958 |
| ML-KEM-768+P521packed | 1,250 | 1,154 | 1,283 | 2,437 | 2,453 | 1,187 | 7,360 |
| ML-KEM-1024+P521packed | 1,634 | 1,634 | 1,667 | 3,301 | 3,317 | 1,667 | 9,952 |

In total the four acts are `148 + 3P + 3C` bytes. For the mandatory suite
that is 1,298 bytes more than draft 0's `X1Kmlkem` (6,062 bytes), which
needed the responder's key in advance and sent it in no act. The DHKEM-only
rows are classical and are listed for comparison; they give no protection
against a quantum attacker.

## Randomness

Every `Encaps`, `KeyGen` and act one's nonce `r` draw fresh randomness. Post
Quantum Noise recommends static-ephemeral entropy combination (SEEC):
mixing a long-term secret into that randomness, so that outputs stay
unpredictable if either the secret or the fresh randomness is good [1,
Section 2.2].

An implementation SHOULD derive the randomness for `Encaps` and `KeyGen`
through a SEEC construction keyed by a long-term secret that is used for
nothing else. The choice is local: it changes nothing on the wire, and a
peer cannot tell whether it is used. The reference implementation takes its
randomness as an `io.Reader` and provides `SEECReader`, which for each read
draws 32 fresh bytes `r` and returns
`HKDF-SHA256(salt = seec_key, ikm = r, info = "pq-bolt-noise seec")`. That
construction is argued in a comment, not proven.

The nonce `r` needs only to differ between connections, so that act one's
tag is never made twice under one key and nonce. It is public.

## Security considerations

Nothing about this protocol's security is proven. What exists:

**The source pattern has no proof that covers it.** The Noise ML-KEM draft
contains no security proof. Post Quantum Noise proves its patterns secure in
a modified fACCE model [1, Section 4], and its pqXX has the tokens of this
pattern without the pre-shared key. Nobody has checked whether that
analysis carries over to the pre-shared key, to this framing, or to a
transport id in place of a secret pre-shared key.

**A symbolic model checks the protocol as written here.** The ProVerif model
in [docs/formal/proverif](../formal/proverif/README.md) treats the KEM, the
hashes and the AEAD as ideal primitives and messages as terms. Against an
attacker who controls the network, can run either role under keys of its
own, and knows the honest responder's static key and transport id,
ProVerif reports true for: injective agreement for responder authentication
after act four; injective agreement for initiator authentication when the
responder reads the first transport message; secrecy of a message sent each
way between the two honest keys; forward secrecy of those messages after
both static keys are given to the attacker, for the responder's message only
in a session whose initiator it has authenticated; as an equivalence, that
the attacker cannot tell which of two initiators connected; and, as
secrecy, that it never learns the key of an initiator whose key is not
published. Against an attacker that does not know the transport id, the
responder's static key stays secret and the responder answers only acts one
that an initiator holding the id made. ProVerif reports, as expected, that
act two alone does not authenticate the responder. Deliberately broken
variants fail the matching queries: without the check of act two's key
against the id, responder authentication and the initiator's identity
secrecy fail; without the pre-shared key, the responder's static key reaches
an attacker that does not know the id. A result in that model says nothing
about a quantum attacker or about the real primitives, and is not a proof.

**Further formal work covers narrower questions, and none of it proves this
protocol secure.** The [Lean model](../formal/lean/README.md) proves
functional statements over abstract primitives and no security property. The
[EasyCrypt proof](../formal/easycrypt/README.md) and the
[VCVio workspace](../formal/vcvio/README.md) are about key secrecy for one
session on each side against a classical adversary: EasyCrypt bounds the
initiator's key secrecy by the IND-CCA security of the ML-KEM half, two HKDF
assumptions and second-preimage resistance of the transport id, and VCVio
restates three of its game steps in Lean. The bound does not apply as stated
to the mandatory suite, since P-521 key generation can reject a seed, and
reaches ML-KEM alone only through an argued instance; the EasyCrypt README
says which lemma applies to which suite. A
[joint ProVerif model](../formal/proverif/shared-key/README.md) of one key
shared with pq-sphinx's onion analyses a configuration ADR-004 rules out.

As a limit of these analyses and not a rule of this document: because the
responder may send transport messages in the same flight as act four, a key
indistinguishability statement can hold only up to the initiator's
acceptance, before either transport key has encrypted anything, so a full
analysis of this protocol has to be a channel-security statement.

**The responder's first flight is not forward-secret against an impostor.**
The model finds this, and it follows from the pattern: a message the
responder sends before it has authenticated the initiator is protected only
by the claimed initiator's static key. This is why
[Authentication](#authentication) limits what may be sent before that point.

**A watcher who knows a transport id can recognize it.** Act one's tag is
under a key derived from the transport id and from `r`, which is sent in the
clear. Anyone who records act one can try every transport id it knows, the
whole of the gossip graph included, and learn which node was dialed. BOLT #8
and `X1Kmlkem` give a watcher no such test (argued, not checked: for
`X1Kmlkem` it assumes an ML-KEM ciphertext does not reveal the key it was
made for). For an announced node the
address usually says as much; it matters most where the address does not
identify the node, as behind a shared proxy.

**The responder sends its static key to anyone who knows the id.** That
reveals nothing the id does not already name, since the id is the key's
hash. A responder whose id is not published keeps both its key and the fact
that it accepts this protocol from anyone who does not have the id.

**Hybrids.** A hybrid is meant to keep the keys secret if either half holds.
For the draft-format hybrids of [Hybrid KEMs](#hybrid-kems), the
concatenated secret is not an IND-CCA KEM by itself: a ciphertext that reuses
an honest ML-KEM half with another DH half decapsulates to a secret that
shares its first 32 bytes. What protects the keys is that `HKDF` keyed by an
unknown 32-byte prefix of its input keying material behaves as a PRF in the
rest. That the P-521 half keeps the keys secret if ML-KEM is broken is
argued, not proven; it would need a Diffie-Hellman assumption. pq-sphinx's
hybrids combine their halves with a PRF over both ciphertexts, and their
"either half" property is prose in the pq-sphinx specification.

**Denial of service.** A peer that does not know the transport id costs the
responder two `HKDF` calls and an AEAD check, on 1,283 bytes for the
mandatory suite, and gets nothing back. A peer that knows it, which for an
announced node is anyone, makes the responder encapsulate once and send
2,437 bytes before anything is authenticated. So does anyone who replays an
act one it recorded, since the responder keeps no replay state; it learns
nothing from the answer, as it lacks the ephemeral key. No cookie is
specified.

## Choices this document makes

The pattern, the token rules and the processing of each act are the Noise
ML-KEM draft's, and the reference implementation reproduces four of the
draft's own `X1X1psk0+mlkem` vectors (see [Test vectors](#test-vectors)).
What this document adds or fixes on top of the draft:

| Point | This document | The draft | Reason |
|---|---|---|---|
| Value of the pre-shared key | The responder's transport id, which is public. | A 32-byte key shared in advance, by its use in Noise a secret. | Gives a URI its 32 bytes and keeps a scan from reaching the static key. It is not used to authenticate anything. |
| Checking the received static key | MUST match the transport id, before act three. | Left to the application, as in Noise. | Without it the initiator encrypts its static key to whoever answered act one. |
| Framing | A version byte before each message, empty payloads, BOLT #8's transport framing. | Any payloads, no version byte. | Keeps BOLT #8's layout; the vectors with empty payloads are checked against a second implementation of the draft's rules. |
| P-521 encoding | `P521packed`, keeping the parity of y. | x only. | See [Hybrid KEMs](#hybrid-kems). |
| KEMs per role | One KEM for ephemeral and static keys. | One KEM per name. | One scheme to implement and audit. |
| Randomness hardening | SEEC recommended, not required, and local. | Not discussed. | Nothing on the wire depends on it. |

Draft 0's departures from the paper's pqXK pseudocode (Algorithm 16 of [1]),
recorded in [ADR-001](../adr/001-pqxk-four-acts.md) and
[ADR-002](../adr/002-noise-draft-x1kmlkem.md), carry over where they still
apply: `e` is sent in the clear and hashed, a static key and the payload
that follows it are two AEAD calls, and the last act ends with a tag and
the split. The paper's pseudocode for pqXX (Algorithm 17) has not been
compared with this pattern line by line.

## Differences from BOLT #8

| | BOLT #8 | This document |
|---|---|---|
| Protocol name | `Noise_XK_secp256k1_ChaChaPoly_SHA256` | `Noise_X1X1psk0+mlkem_<kem>_ChaChaPoly_SHA256` |
| What the initiator needs | the responder's 33-byte public key | the responder's 32-byte transport id |
| Acts | three | four |
| Act one | `e`, `es` | `psk`, `r`, `e` |
| Act two | `e`, `ee` | `ekem`, `s` |
| Act three | `s`, `se` | `skem`, `s` |
| Act four | none | `skem` |
| Responder authenticated | after act two | after act four |
| Initiator authenticated | after act three | after its first transport message |
| Version byte | 0 | not assigned; vectors use 1 |
| Act sizes | 50, 50, 66 | `1+16+P+16`, `1+C+P+32`, `1+C+P+48`, `1+C+32` |
| Hash, KDF, AEAD, nonces, framing, rotation | as BOLT #8 | unchanged, with `HKDF3` for the pre-shared key |

## Not yet specified

- The version byte of the mandatory suite, `ML-KEM-768+P521packed`
  ([ADR-004](../adr/004-mandatory-hybrid-separate-keys.md)).
- How a node that speaks both BOLT #8 and this protocol chooses between
  them.
- How long a node keeps its static transport key, and how peers holding an
  old transport id learn the new one.

## Test vectors

`testdata/vectors.json` holds one complete handshake for each of ML-KEM-768,
DHKEM-secp384k1+ML-KEM-768, DHKEM-P521+ML-KEM-768 and
ML-KEM-768+P521packed. Each lists the KEM, the version, the protocol name,
the seeds the static keys are derived from, the static public keys, the
responder's transport id, the seeds that SHAKE-256 expands into each side's
randomness (the initiator draws act one's nonce, its ephemeral key seed and
then the encapsulation seed of act three; the responder draws the
encapsulation seeds of acts two and four), the nonce, the ephemeral key seed
and public key, every encapsulation (the key, the seed, the ciphertext and
the shared secret of acts two, three and four), `ck` and `h` after
initialization and after each act, the four acts, both transport keys, and
transport messages: the responder's first message, then the initiator's
messages 0, 1, 500, 501, 1000 and 1001 of 1002 copies of `hello`, which
cross both key rotations. The transport layer also reproduces BOLT #8's own
message encryption vectors.

`testdata/noise-mlkem-draft.json` holds four of the Noise ML-KEM draft's own
`X1X1psk0+mlkem` vectors: `MLKEM768` with ChaChaPoly and SHA-256,
`MLKEM1024` with ChaChaPoly and BLAKE2s, `MLKEM768+P521` with AES-GCM and
SHA-512, and `MLKEM1024+P521` with AES-GCM and BLAKE2b. They use another
prologue, a pre-shared key that is not a transport id and non-empty
payloads, and the two hybrids use the draft's x-only P-521, so they are not
handshakes of this protocol. The hybrid vectors run through the reference
implementation's `hybrid` construction over a test-only x-only P-521, which
checks the order of the halves and the concatenation of the secrets. The
tests reproduce all four with a separate implementation of the pattern, then
check that it agrees with this one under this protocol's parameters.

The vectors exercise the KEM through its deterministic, seeded algorithms
(`DeriveKeyPair` and `Encapsulate` with a seed), which the reference
implementation's `KEM` interface exposes.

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
   [docs/raw/2026-12-21-noise-mlkem-draft.md](../raw/2026-12-21-noise-mlkem-draft.md),
   and for the pre-shared key and its vectors in
   [docs/raw/2026-12-21-noise-mlkem-draft-psk.md](../raw/2026-12-21-noise-mlkem-draft-psk.md).
6. NIST. Digital Signature Standard (DSS), FIPS 186-5, Section 6, and
   Recommendations for Discrete Logarithm-Based Cryptography, SP 800-186:
   the curve P-521.
7. libp521, https://github.com/Roasbeef/libp521. The packed encoding is
   `PublicKey.SerializePacked`, and the shared secret is
   `PrivateKey.ECDH`, added at commit 88cba29.
