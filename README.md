# pq-bolt-noise

The BOLT 8 transport handshake with its three Diffie-Hellman steps
replaced by KEM operations, written against an interface so that the KEM
can be swapped.

This is a design draft. There is no code, and nothing about its security
is proven.

- [Design draft](docs/design.md)

Related: [pq-sphinx](https://github.com/Roasbeef/pq-sphinx) for the onion
and the KEM implementations, pq-lightning-channels for the channel
type.
