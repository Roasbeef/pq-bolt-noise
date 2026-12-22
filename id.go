package pqnoise

import (
	"crypto/sha256"
	"encoding/hex"

	"github.com/roasbeef/pq-sphinx/kem"
)

// This file names a node's static transport key with 32 bytes. The key
// itself is over a kilobyte for the mandatory suite, too large for a node
// URI. The hash goes in the URI instead, and the handshake checks the key
// against it: act one uses it as the pre-shared key, and act two's reader
// compares the key it receives with it.

// TransportIDSize is the length of a transport id.
const TransportIDSize = 32

// transportIDTag is the tag of the tagged hash that makes a transport id.
const transportIDTag = "lightning/transport_id"

// pskNonceSize is the length of the random nonce that follows the
// pre-shared key in act one.
const pskNonceSize = 16

// TransportID names a static transport key: SHA-256 of the tag hash
// twice, then the key's encoding, the tagged hash of BIP 340 with the tag
// "lightning/transport_id". It is what a node URI carries, as
// <transport id>@host:port, and it is act one's pre-shared key. It is not a
// secret, and knowing it proves nothing.
type TransportID [TransportIDSize]byte

// NewTransportID returns the transport id of a static public key.
func NewTransportID(pub kem.PublicKey) TransportID {
	return transportIDOf(pub.Bytes())
}

// transportIDOf hashes a public key's encoding.
func transportIDOf(pub []byte) TransportID {
	tag := sha256.Sum256([]byte(transportIDTag))

	h := sha256.New()
	h.Write(tag[:])
	h.Write(tag[:])
	h.Write(pub)

	var id TransportID
	h.Sum(id[:0])

	return id
}

// String returns the id in hex, as a URI writes it.
func (id TransportID) String() string {
	return hex.EncodeToString(id[:])
}
