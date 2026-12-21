package hybrid

import (
	"errors"

	p521 "github.com/roasbeef/libp521"
)

// P521 is NIST P-521 with libp521's packed points: 66 bytes holding x, with
// the parity of y in the high bit of the first byte. The draft's P521 sends
// x alone in the same 66 bytes. Keeping the parity costs nothing on the wire
// and makes the shared secret the full point, so that negating a public key
// in flight changes the secret. A suite that uses it is named P521packed,
// since it is not the draft's P521.
var P521 DH = p521DH{}

// p521DH implements DH with libp521.
type p521DH struct{}

// Name returns the name in the protocol name.
func (p521DH) Name() string {
	return "P521packed"
}

// PublicKeySize returns the packed point size.
func (p521DH) PublicKeySize() int {
	return p521.PubKeyBytesLenPacked
}

// SecretKeySize returns the scalar size.
func (p521DH) SecretKeySize() int {
	return p521.PrivKeyBytesLen
}

// KeyPair keeps the low 521 bits of seed, as libp521's NewPrivateKey does,
// and fails if the result is zero or not below the group order. For a
// uniform seed that happens with probability below 2^-259. The public key
// is the packed point.
func (p521DH) KeyPair(seed []byte) ([]byte, []byte, error) {
	if len(seed) != p521.PrivKeyBytesLen {
		return nil, nil, errors.New("hybrid: P-521 seed length")
	}

	secret := append([]byte(nil), seed...)
	secret[0] &= 1
	k, err := p521.ParsePrivateKey(secret)
	if err != nil {
		return nil, nil, err
	}

	return secret, k.PubKey().SerializePacked(), nil
}

// ValidPublicKey reports whether pub is a canonical packed point.
func (p521DH) ValidPublicKey(pub []byte) bool {
	_, err := p521.ParsePacked(pub)
	return err == nil
}

// DH returns the shared point, packed.
func (p521DH) DH(secret, pub []byte) ([]byte, error) {
	k, err := p521.ParsePrivateKey(secret)
	if err != nil {
		return nil, err
	}
	pk, err := p521.ParsePacked(pub)
	if err != nil {
		return nil, err
	}

	return k.ECDH(pk)
}
