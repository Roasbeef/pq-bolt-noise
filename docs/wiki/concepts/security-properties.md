---
title: Security properties
type: concept
updated: 2026-12-21
sources: [docs/spec/pq-transport.md, docs/formal/proverif/README.md, docs/formal/proverif/shared-key/README.md, docs/formal/lean/README.md, docs/formal/easycrypt/README.md, docs/next.md, README.md, docs/raw/2026-12-07-pq-noise-paper.md]
---

# Security properties

Nothing about this protocol's security is proven. This page separates what
exists from what does not.

## Argued

The source pattern has a computational analysis. Post Quantum Noise proves
its patterns in a modified fACCE model, assuming IND-CCA KEMs, a
pseudorandom hash object, a secure AEAD and a SEEC scheme. This repository's
wire format departs from the paper's generated pseudocode in the ways the
spec lists, and nobody has checked that the proof carries over. The paper
notes read here do not include its proofs. pq-sphinx's hybrids' "either half
holds" property is prose in pq-sphinx's spec, and so is the P-521 half's
contribution in the draft-format hybrids. SEEC's construction here is
argued in a code comment. The timing argument for explicit decapsulation
failures is prose and not measured.

## Checked in a symbolic model

ProVerif 2.05, on 2026-12-07, with ideal primitives. Against an attacker who
controls the network and can run either role under keys of its own, the model
reports true for responder authentication after act two, initiator
authentication when the responder reads the first transport message,
secrecy of a message each way between the two honest keys, forward secrecy of
those messages after both static keys are given to the attacker (for the
responder's message only in a session where it authenticated the initiator),
and identity hiding of the initiator as an equivalence. It also reports, as
expected, that the responder's first flight is not forward-secret against an
impostor. Four broken variants fail the matching properties. See the
[ProVerif model](../implementation/proverif-model.md). A result there says
nothing about a quantum attacker, about ML-KEM, or about the Go code.

A second, joint ProVerif model gives each node one static KEM key used both
as its handshake static key and as its pq-sphinx hop key, with both
protocols running in parallel. ProVerif 2.05 reported, on 2026-12-08, the
same results for each protocol as its own model gives, so it finds no
cross-protocol attack. Removing the key separation alone changes nothing;
removing it and also publishing the onion's replay tag makes responder
authentication and the secrecy of the initiator's message false. The
separation itself was read from the code, not checked by the model, and the
forward secrecy run leaves out the onion's three-hop routes. The protocol
keeps the two keys separate
([ADR-004](../../adr/004-mandatory-hybrid-separate-keys.md)), so this
configuration is not the deployed one. See the
[joint model's README](../../formal/proverif/shared-key/README.md).

## Proven in Lean, as functional statements

The [Lean model](../../formal/lean/README.md) proves, over abstract
primitives, that an honest run agrees on keys and hashes given the KEM
round trips, that the final hash equals the transcript of the four acts,
that two different sets of acts with the same transcript imply a named hash
collision, that the version bytes are not hashed, that an altered act is
accepted only through a named collision or AEAD forgery, and the transport
nonce and rekey schedule. It runs the whole honest handshake, on a KEM that
replays the vectors' recorded KEM outputs, and the transport encryption
against `testdata/vectors.json`, matching the Go bytes. The
[Goose workspace](../../formal/goose/README.md) proves five Go function
bodies, and the [VCVio workspace](../../formal/vcvio/README.md) restates the
EasyCrypt games with three of their eight steps proved. None of this is a
security property: it says nothing about an attacker who knows keys, about
secrecy, or about how likely the named events are.

## Proven computationally in EasyCrypt, one property

The [EasyCrypt proof](../../formal/easycrypt/README.md) shows, against a
classical adversary that controls the network and holds every secret key
except the responder's static key, with one initiator and one responder
session, that the initiator's transport keys at acceptance cannot be told
from a fresh uniform pair. Since 2026-12-21 the KEM is modelled as the
draft's hybrid, ML-KEM followed by an abstract Diffie-Hellman with the two
secrets concatenated, and the adversary also holds the responder's DH secret
key. The bound is ML-KEM's IND-CCA advantage, an assumption that HKDF at the
public salt, keyed by the uniform ML-KEM secret, is a PRF in the DH output
that follows it (`IkmGame`), HKDF as a multi-key PRF under its salt, and, in
the form without perfect correctness, twice ML-KEM's failure probability. It
uses neither the AEAD nor the ephemeral KEM. ML-KEM alone is the case with a
one-value DH, which is argued and not checked in EasyCrypt. The delta form
assumes DH key generation always succeeds, which P-521 misses with
probability below 2^-262. It says nothing about
authentication, forward secrecy, the responder's keys, more than one
session, the transport layer or quantum adversaries. Because the responder
may send transport messages with act four, a key indistinguishability
statement stops at the initiator's acceptance; a full proof has to be a
channel-security statement.

## Tested

`make check` on 2026-12-07 passes, with coverage at 99.7% of statements. The
tests, fuzz targets and vectors are on the [testing](../implementation/testing.md)
page. They check the code against this repository's reading of the spec and
against BOLT 8's transport vectors; the handshake vectors are self-generated.

## Not checked

No independent implementation has consumed the vectors, though the tests
reproduce two of the Noise ML-KEM draft's own (see
[testing](../implementation/testing.md)). Nothing about timing:
the KEM code is pq-sphinx's, with no constant-time audit, and secrets are not
zeroized. There is no `net.Conn` wrapper, listener, or interoperation with
lnd. Model gaps: one message each way, no mid-session compromise, no
randomness compromise. The shared key with the onion protocol is modelled
only symbolically; joint security under one IND-CCA key with both
protocols' decapsulation oracles is unproven.
Denial of service is a stated concern: act one is `1 + P + C + 16` bytes and
costs one decapsulation before anything is authenticated, and no cheaper
first act or cookie is specified.
