# Delving Bitcoin 3338: design for a Bitcoin cryptography upgrade

Pointer, filed 2026-12-07. This file does not reproduce the post.

- Thread: https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338
- Revision read: not recorded.

## What the repository's documents say was used

The design draft and ADR-001 cite the thread as "the base-layer proposal
this work follows", motivated by doubt about secp256k1 against classical
attack. That motivation is the reason both documents give for rejecting
the Noise hybrid forward secrecy extension: it would leave authentication
resting on secp256k1 alone.

## What is unclear

Whether the thread was read, or whether this was taken from the owner's
direction or from pq-sphinx's documents, is not recorded in this
repository. The characterization of the post's motivation is the
documents' and was not checked against the post here.
