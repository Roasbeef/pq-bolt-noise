// Package hybrid holds the hybrid KEMs of the Noise ML-KEM draft: ML-KEM
// followed by a Diffie-Hellman function, with public keys, ciphertexts and
// shared secrets each the concatenation of the ML-KEM part and the
// Diffie-Hellman part, in that order. A Diffie-Hellman "ciphertext" is the
// public half of a fresh key pair.
//
// The secrets are not combined here. The handshake mixes the whole
// concatenation into its chaining key, after it has hashed the ciphertext
// into the transcript. That is the draft's construction and differs from
// pq-sphinx's hybrids, which combine the two secrets with a PRF over both
// ciphertexts into 32 bytes, as the onion needs.
//
// The package is separate from pqnoise because the root package must not
// name a concrete KEM.
package hybrid

import (
	"fmt"

	"github.com/roasbeef/pq-sphinx/kem"
)

// The hybrids this repository defines.
var (
	// MLKEM768P521 is ML-KEM-768 followed by P-521 with packed points.
	MLKEM768P521 = New(kem.MLKEM768, P521)

	// MLKEM1024P521 is ML-KEM-1024 followed by P-521 with packed points.
	MLKEM1024P521 = New(kem.MLKEM1024, P521)
)

// All returns the hybrids this package defines, in a stable order.
func All() []*KEM {
	return []*KEM{MLKEM768P521, MLKEM1024P521}
}

// DH is a Diffie-Hellman function in the form the hybrid needs. Keys are
// byte strings: a secret key of SecretKeySize bytes and a public key of
// PublicKeySize bytes.
type DH interface {
	// Name is the function's name in the protocol name.
	Name() string

	// PublicKeySize is the length of a public key, which is also the
	// length of the hybrid ciphertext's Diffie-Hellman part.
	PublicKeySize() int

	// SecretKeySize is the length of a secret key and of the seed that
	// KeyPair turns into one.
	SecretKeySize() int

	// KeyPair turns seed into a valid secret key and its public key, or
	// fails.
	KeyPair(seed []byte) (secret, pub []byte, err error)

	// ValidPublicKey reports whether pub encodes a valid public key.
	ValidPublicKey(pub []byte) bool

	// DH returns the shared secret of a secret key and a public key,
	// and fails if the public key is invalid.
	DH(secret, pub []byte) ([]byte, error)
}

// KEM is ML-KEM followed by a Diffie-Hellman function.
type KEM struct {
	mlkem kem.Scheme
	dh    DH
}

// New returns the hybrid of mlkem and dh. Keys belong to the instance that
// made them: another instance refuses them with kem.ErrKeyType, even one
// built from the same halves.
func New(mlkem kem.Scheme, dh DH) *KEM {
	return &KEM{mlkem: mlkem, dh: dh}
}

// publicKey is a hybrid public key with its encoding cached.
type publicKey struct {
	scheme *KEM
	mlkem  kem.PublicKey
	dh     []byte
	raw    []byte
}

// Bytes returns the wire encoding of the key.
func (p *publicKey) Bytes() []byte {
	return p.raw
}

// privateKey is a hybrid private key.
type privateKey struct {
	mlkem kem.PrivateKey
	dh    []byte
	pub   *publicKey
}

// Public returns the matching public key.
func (p *privateKey) Public() kem.PublicKey {
	return p.pub
}

// Name joins the two names with a plus, as the draft does.
func (h *KEM) Name() string {
	return h.mlkem.Name() + "+" + h.dh.Name()
}

// PublicKeySize returns the encoded public key length.
func (h *KEM) PublicKeySize() int {
	return h.mlkem.PublicKeySize() + h.dh.PublicKeySize()
}

// CiphertextSize returns the ciphertext length.
func (h *KEM) CiphertextSize() int {
	return h.mlkem.CiphertextSize() + h.dh.PublicKeySize()
}

// KeySeedSize returns the key seed length: ML-KEM's seed, then the
// Diffie-Hellman secret key.
func (h *KEM) KeySeedSize() int {
	return h.mlkem.KeySeedSize() + h.dh.SecretKeySize()
}

// EncapSeedSize returns the encapsulation seed length: ML-KEM's seed, then
// the secret key of the fresh Diffie-Hellman key pair.
func (h *KEM) EncapSeedSize() int {
	return h.mlkem.EncapSeedSize() + h.dh.SecretKeySize()
}

// newPublicKey joins two validated public keys.
func (h *KEM) newPublicKey(mlkem kem.PublicKey, dh []byte) *publicKey {
	return &publicKey{
		scheme: h, mlkem: mlkem, dh: dh, raw: concat(mlkem.Bytes(), dh),
	}
}

// DeriveKeyPair derives each half's key pair from its share of seed.
func (h *KEM) DeriveKeyPair(seed []byte) (kem.PrivateKey, error) {
	if len(seed) != h.KeySeedSize() {
		return nil, kem.ErrSeed
	}

	split := h.mlkem.KeySeedSize()
	mlkem, err := h.mlkem.DeriveKeyPair(seed[:split])
	if err != nil {
		return nil, err
	}
	secret, pub, err := h.dh.KeyPair(seed[split:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", kem.ErrSeed, err)
	}

	return &privateKey{
		mlkem: mlkem,
		dh:    secret,
		pub:   h.newPublicKey(mlkem.Public(), pub),
	}, nil
}

// ParsePublicKey decodes and validates both halves of a public key.
func (h *KEM) ParsePublicKey(b []byte) (kem.PublicKey, error) {
	if len(b) != h.PublicKeySize() {
		return nil, kem.ErrPublicKey
	}

	split := h.mlkem.PublicKeySize()
	mlkem, err := h.mlkem.ParsePublicKey(b[:split])
	if err != nil {
		return nil, err
	}
	dh := b[split:]
	if !h.dh.ValidPublicKey(dh) {
		return nil, kem.ErrPublicKey
	}

	return h.newPublicKey(mlkem, append([]byte(nil), dh...)), nil
}

// Encapsulate encapsulates to the ML-KEM half and runs Diffie-Hellman with a
// fresh key pair against the other half.
func (h *KEM) Encapsulate(pk kem.PublicKey, seed []byte) ([]byte, []byte,
	error) {

	hpk, ok := pk.(*publicKey)
	if !ok || hpk.scheme != h {
		return nil, nil, kem.ErrKeyType
	}
	if len(seed) != h.EncapSeedSize() {
		return nil, nil, kem.ErrSeed
	}

	split := h.mlkem.EncapSeedSize()
	ct1, ss1, err := h.mlkem.Encapsulate(hpk.mlkem, seed[:split])
	if err != nil {
		return nil, nil, err
	}

	secret, ephemeral, err := h.dh.KeyPair(seed[split:])
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", kem.ErrSeed, err)
	}
	// The public key was validated when it was built and the secret by
	// KeyPair, so this fails only on a DH that breaks its own contract.
	ss2, err := h.dh.DH(secret, hpk.dh)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", kem.ErrPublicKey, err)
	}

	return concat(ct1, ephemeral), concat(ss1[:], ss2), nil
}

// Decapsulate decapsulates the ML-KEM half and runs Diffie-Hellman against
// the ephemeral public key in the other. An invalid ephemeral key fails
// with kem.ErrCiphertext.
func (h *KEM) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	hsk, ok := sk.(*privateKey)
	if !ok || hsk.pub.scheme != h {
		return nil, kem.ErrKeyType
	}
	if len(ct) != h.CiphertextSize() {
		return nil, kem.ErrCiphertext
	}

	split := h.mlkem.CiphertextSize()
	ss1, err := h.mlkem.Decapsulate(hsk.mlkem, ct[:split])
	if err != nil {
		return nil, err
	}
	ss2, err := h.dh.DH(hsk.dh, ct[split:])
	if err != nil {
		return nil, fmt.Errorf("%w: %w", kem.ErrCiphertext, err)
	}

	return concat(ss1[:], ss2), nil
}

// concat returns a followed by b in a new slice.
func concat(a, b []byte) []byte {
	out := make([]byte, 0, len(a)+len(b))
	out = append(out, a...)

	return append(out, b...)
}
