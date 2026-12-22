# ADR-004: A hybrid is mandatory, and the transport key is not the onion key

Date: 2026-12-21. Status: accepted by the owner, who ruled that the
transport is to be fully hybrid and that a node's static transport key and
its pq-sphinx onion key are two separate keys.

## Context

Two questions were left to the owner. Which suite is mandatory was left open
by ADR-002 and ADR-003; the candidates were the draft-format hybrid
`ML-KEM-768+P521packed` and ML-KEM-768 alone. Whether the transport static
key is also the onion key ([#1](https://github.com/Roasbeef/pq-bolt-noise/issues/1))
was argued from both sides: one key saves a public key in every
`node_announcement`, and the joint ProVerif model in
`docs/formal/proverif/shared-key/` finds no cross-protocol attack with one
key, symbolically, but nothing joint is proven computationally.

## Decision

1. The mandatory suite is `ML-KEM-768+P521packed`
   ([ADR-003](003-draft-hybrids-packed-p521.md)): every implementation
   supports it. ML-KEM alone and the other hybrids stay optional.
2. A node's static transport key and its onion key are separate key pairs.
   The transport key is never used to decapsulate an onion, and the onion
   key never answers a handshake. In `node_announcement_2` they are two
   entries of the `kem_keys` TLV, one per usage bit; that layout belongs to
   pq-lightning-gossip ([its #11](https://github.com/Roasbeef/pq-lightning-gossip/issues/11)).

The version byte of the mandatory suite stays unassigned; the vectors keep
version 1 as a placeholder.

## Consequences

With separate keys, no cross-protocol argument is needed: the joint ProVerif
model becomes an analysis of a configuration this protocol does not use, and
the computational joint statement is no longer a gap. The two keys can rotate
on their own schedules, which the gossip repository's delegation design
already wants. The cost is a second public key in every announcement: 1,250
bytes for `ML-KEM-768+P521packed` (the spec's suite table: 1,184 + 66).

The transport no longer has to use the onion's suite. pq-sphinx's onion
hybrids are curve first with a 32-byte combined secret, a different format,
so tying the two would have meant one of them changing; with separate keys
each protocol keeps the format it needs.

The EasyCrypt result covers the mandatory suite only through its ML-KEM
half, with the responder's P-521 key given to the adversary. What the P-521
half adds if ML-KEM breaks is argued, not proven.

## Addendum, 2026-12-21

The last paragraph above says too much. As stated, the EasyCrypt result with
a failure probability does not apply to the mandatory suite: it assumes that
Diffie-Hellman key generation always returns, and P-521 rejects a seed with
probability below 2^-262 (the
[README](../formal/easycrypt/README.md#which-lemma-applies-to-which-suite)
has the detail). It covers ML-KEM alone.
