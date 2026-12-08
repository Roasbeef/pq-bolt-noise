// Package pqnoise is the BOLT 8 transport handshake with its three
// Diffie-Hellman steps replaced by KEM operations: the pqXK pattern of Post
// Quantum Noise, framed as four acts in the style of BOLT 8, followed by
// BOLT 8's transport encryption unchanged.
//
// The package is written against kem.Scheme from pq-sphinx and never names
// a scheme or branches on which one is in use. The only scheme properties
// that reach the wire are the public key size and the ciphertext size, and
// the scheme's name, which is part of the protocol name and so of every
// key. Swapping ML-KEM for a hybrid or for Kaiburr is a matter of passing
// another kem.Scheme to NewParams.
//
// The package holds the handshake and transport state machine only. Reading
// acts from a connection, timeouts, and the net.Conn and listener wrappers
// that lnd's brontide package provides around its Machine are left to the
// caller.
package pqnoise

import (
	"errors"

	"github.com/roasbeef/pq-sphinx/kem"
)

// Params fixes what both ends of a connection must agree on: the version
// byte that starts every act and the KEM. They are kept together because
// the version byte identifies a suite, and a suite is a version and a KEM.
type Params struct {
	// version is the first byte of every act.
	version byte

	// scheme is the KEM used for every encapsulation.
	scheme kem.Scheme

	// protocolName is the Noise protocol name, hashed into the initial
	// chaining key and handshake hash.
	protocolName []byte
}

// ErrNilScheme is returned by NewParams when no scheme is given.
var ErrNilScheme = errors.New("pqnoise: nil KEM scheme")

// NewParams returns the parameters for the given version byte and KEM.
func NewParams(version byte, scheme kem.Scheme) (*Params, error) {
	if scheme == nil {
		return nil, ErrNilScheme
	}

	return &Params{
		version:      version,
		scheme:       scheme,
		protocolName: []byte(ProtocolName(scheme)),
	}, nil
}

// ProtocolName returns the Noise protocol name for a KEM, such as
// "Noise_pqXK_ML-KEM-768_ChaChaPoly_SHA256". The KEM section is the
// scheme's Name, so two schemes never share a protocol name, and a peer
// that uses a different scheme fails the first tag.
func ProtocolName(scheme kem.Scheme) string {
	return "Noise_pqXK_" + scheme.Name() + "_ChaChaPoly_SHA256"
}

// Version returns the version byte.
func (p *Params) Version() byte {
	return p.version
}

// Scheme returns the KEM.
func (p *Params) Scheme() kem.Scheme {
	return p.scheme
}

// ActOneSize is the length of act one: the version, the ciphertext to the
// responder's static key, the initiator's ephemeral public key, and a tag.
//
//	1 + C + P + 16
func (p *Params) ActOneSize() int {
	return 1 + p.scheme.CiphertextSize() + p.scheme.PublicKeySize() +
		macSize
}

// ActTwoSize is the length of act two: the version, the ciphertext to the
// initiator's ephemeral key, and a tag.
//
//	1 + C + 16
func (p *Params) ActTwoSize() int {
	return 1 + p.scheme.CiphertextSize() + macSize
}

// ActThreeSize is the length of act three: the version, the initiator's
// static public key encrypted with its tag, and a tag.
//
//	1 + P + 16 + 16
func (p *Params) ActThreeSize() int {
	return 1 + p.scheme.PublicKeySize() + macSize + macSize
}

// ActFourSize is the length of act four: the version, the ciphertext to the
// initiator's static key encrypted with its tag, and a tag.
//
//	1 + C + 16 + 16
func (p *Params) ActFourSize() int {
	return 1 + p.scheme.CiphertextSize() + macSize + macSize
}

// HandshakeSize is the total length of the four acts.
func (p *Params) HandshakeSize() int {
	return p.ActOneSize() + p.ActTwoSize() + p.ActThreeSize() +
		p.ActFourSize()
}
