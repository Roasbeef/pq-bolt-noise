package pqnoise

import (
	"fmt"
	"io"

	"github.com/roasbeef/pq-sphinx/kem"
)

// KEM is what the handshake needs from a key encapsulation mechanism. It is
// pq-sphinx's kem.Scheme with one difference: the shared secret is a byte
// slice of a length the KEM chooses, not a fixed 32 bytes. The Noise ML-KEM
// draft forms a hybrid by concatenating its halves' secrets, and MixKey
// takes them whole, so a hybrid's secret is longer than 32 bytes. pq-sphinx's
// onion needs exactly 32, which is why the interface is defined here and not
// widened there.
//
// FromScheme turns any kem.Scheme into a KEM. The hybrid package holds the
// draft's hybrids.
type KEM interface {
	// Name is a stable identifier, such as "ML-KEM-768". With its
	// hyphens removed it is the KEM part of the protocol name.
	Name() string

	// PublicKeySize is the length in bytes of an encoded public key.
	PublicKeySize() int

	// CiphertextSize is the length in bytes of a ciphertext.
	CiphertextSize() int

	// KeySeedSize is the length of the seed DeriveKeyPair consumes.
	KeySeedSize() int

	// EncapSeedSize is the length of the seed Encapsulate consumes.
	EncapSeedSize() int

	// DeriveKeyPair deterministically derives a key pair from seed.
	DeriveKeyPair(seed []byte) (kem.PrivateKey, error)

	// ParsePublicKey decodes and validates an encoded public key.
	ParsePublicKey(b []byte) (kem.PublicKey, error)

	// Encapsulate produces a ciphertext for pk and the secret it
	// carries, as a deterministic function of pk and seed.
	Encapsulate(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error)

	// Decapsulate recovers the secret carried by ct. Every failure that
	// depends on ct must wrap kem.ErrCiphertext, which the handshake
	// reports exactly as it reports a failed tag.
	Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error)
}

// schemeKEM adapts a kem.Scheme, whose secret is always 32 bytes.
type schemeKEM struct {
	kem.Scheme
}

// FromScheme returns s as a KEM.
func FromScheme(s kem.Scheme) KEM {
	if s == nil {
		return nil
	}

	return schemeKEM{Scheme: s}
}

// Encapsulate produces a ciphertext for pk and the secret it carries.
func (s schemeKEM) Encapsulate(pk kem.PublicKey, seed []byte) ([]byte,
	[]byte, error) {

	ct, ss, err := s.Scheme.Encapsulate(pk, seed)
	if err != nil {
		return nil, nil, err
	}

	return ct, ss[:], nil
}

// Decapsulate recovers the secret carried by ct.
func (s schemeKEM) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte,
	error) {

	ss, err := s.Scheme.Decapsulate(sk, ct)
	if err != nil {
		return nil, err
	}

	return ss[:], nil
}

// readSeed reads n bytes of randomness.
func readSeed(rand io.Reader, n int, what string) ([]byte, error) {
	seed := make([]byte, n)
	if _, err := io.ReadFull(rand, seed); err != nil {
		return nil, fmt.Errorf("reading %s: %w", what, err)
	}

	return seed, nil
}

// generateKey creates a key pair for k with randomness from rand.
func generateKey(k KEM, rand io.Reader) (kem.PrivateKey, error) {
	seed, err := readSeed(rand, k.KeySeedSize(), "key seed")
	if err != nil {
		return nil, err
	}

	return k.DeriveKeyPair(seed)
}

// encapsulate encapsulates to pk under k with randomness from rand.
func encapsulate(k KEM, rand io.Reader, pk kem.PublicKey) ([]byte, []byte,
	error) {

	seed, err := readSeed(rand, k.EncapSeedSize(), "encapsulation seed")
	if err != nil {
		return nil, nil, err
	}

	return k.Encapsulate(pk, seed)
}
