// Package pqnoise is a transport handshake for Lightning built from KEM
// operations: the X1X1psk0+mlkem pattern of the Noise ML-KEM draft, framed
// as four acts in the style of BOLT 8, followed by BOLT 8's transport
// encryption unchanged. Post Quantum Noise calls the pattern without the
// pre-shared key pqXX. The pre-shared key is the responder's transport id,
// the 32-byte hash of its static key, so an initiator needs only that hash
// to connect, and a peer that does not know it gets no answer.
//
// The package is written against its KEM interface and never names a
// scheme or branches on which one is in use. The only scheme properties
// that reach the wire are the public key size and the ciphertext size, and
// the scheme's name, which is part of the protocol name and so of every
// key. Swapping ML-KEM for a hybrid or for Kaiburr is a matter of passing
// another KEM to NewParams: FromScheme adapts any kem.Scheme from
// pq-sphinx, and the hybrid package holds the Noise draft's hybrids.
//
// The package holds the handshake and transport state machine only. Reading
// acts from a connection, timeouts, and the net.Conn and listener wrappers
// that lnd's brontide package provides around its Machine are left to the
// caller.
package pqnoise

import (
	"errors"
	"strings"
)

// Params fixes what both ends of a connection must agree on: the version
// byte that starts every act and the KEM. They are kept together because
// the version byte identifies a suite, and a suite is a version and a KEM.
type Params struct {
	// version is the first byte of every act.
	version byte

	// scheme is the KEM used for every encapsulation.
	scheme KEM

	// protocolName is the Noise protocol name, hashed into the initial
	// chaining key and handshake hash.
	protocolName []byte
}

// ErrNilScheme is returned by NewParams when no scheme is given.
var ErrNilScheme = errors.New("pqnoise: nil KEM scheme")

// NewParams returns the parameters for the given version byte and KEM.
func NewParams(version byte, scheme KEM) (*Params, error) {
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
// "Noise_X1X1psk0+mlkem_MLKEM768_ChaChaPoly_SHA256". The KEM section is the
// scheme's Name without its hyphens, which gives ML-KEM the names the Noise
// ML-KEM draft uses. No two schemes share a protocol name, so a peer that
// uses a different scheme fails the first tag.
//
// The draft defines the pattern for ML-KEM-768 and ML-KEM-1024 only, alone or
// followed by a Diffie-Hellman function. A name this function gives any other
// scheme, including pq-sphinx's hybrids and the packed P-521 hybrids, is this
// package's own.
func ProtocolName(scheme KEM) string {
	kemName := strings.ReplaceAll(scheme.Name(), "-", "")

	return "Noise_X1X1psk0+mlkem_" + kemName + "_ChaChaPoly_SHA256"
}

// Version returns the version byte.
func (p *Params) Version() byte {
	return p.version
}

// KEM returns the KEM.
func (p *Params) KEM() KEM {
	return p.scheme
}

// ActOneSize is the length of act one: the version, the nonce that follows
// the pre-shared key, the initiator's ephemeral public key, and a tag.
//
//	1 + 16 + P + 16
func (p *Params) ActOneSize() int {
	return 1 + pskNonceSize + p.scheme.PublicKeySize() + macSize
}

// ActTwoSize is the length of act two: the version, the ciphertext to the
// initiator's ephemeral key, the responder's static public key encrypted
// with its tag, and a tag.
//
//	1 + C + P + 16 + 16
func (p *Params) ActTwoSize() int {
	return 1 + p.scheme.CiphertextSize() + p.scheme.PublicKeySize() +
		macSize + macSize
}

// ActThreeSize is the length of act three: the version, the ciphertext to
// the responder's static key and the initiator's static public key, each
// encrypted with its tag, and a tag.
//
//	1 + C + 16 + P + 16 + 16
func (p *Params) ActThreeSize() int {
	return 1 + p.scheme.CiphertextSize() + macSize +
		p.scheme.PublicKeySize() + macSize + macSize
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
