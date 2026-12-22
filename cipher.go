package pqnoise

import (
	"crypto/cipher"
	"crypto/sha256"
	"encoding/binary"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// This file is the symmetric layer of BOLT 8, kept byte for byte: the
// ChaCha20-Poly1305 cipher state with BOLT 8's nonce encoding and key
// rotation, and the Noise symmetric state built on HKDF-SHA256 and SHA-256,
// with Noise's MixKeyAndHash added for the pre-shared key.
// Nothing in it depends on the KEM. It is a separate file so that the
// handshake code in machine.go reads as the pattern and nothing else, and so
// that the transport test against BOLT 8's own vectors exercises exactly the
// code the handshake uses.

const (
	// keySize is the length of every symmetric key, chaining key and
	// handshake hash.
	keySize = 32

	// macSize is the length of a Poly1305 tag.
	macSize = 16

	// keyRotationInterval is the number of encryptions or decryptions
	// under one key after which the key is rotated, as in BOLT 8.
	keyRotationInterval = 1000
)

// cipherState is one direction of ChaCha20-Poly1305 with a 64-bit counter
// nonce. During the handshake it holds the temporary key; after the split
// it holds a transport key and the salt used to rotate it.
type cipherState struct {
	// nonce counts the operations performed under the current key.
	nonce uint64

	// secretKey is the current key.
	secretKey [keySize]byte

	// salt is the chaining key used when the key is rotated.
	salt [keySize]byte

	// aead is the cipher keyed with secretKey.
	aead cipher.AEAD
}

// nonceBytes encodes the counter as BOLT 8 does: four zero bytes, then the
// counter as a 64-bit little-endian integer.
func (c *cipherState) nonceBytes() [chacha20poly1305.NonceSize]byte {
	var n [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(n[4:], c.nonce)

	return n
}

// advance increments the nonce and rotates the key when the counter reaches
// the rotation interval.
func (c *cipherState) advance() {
	c.nonce++
	if c.nonce == keyRotationInterval {
		c.rotateKey()
	}
}

// encrypt seals plaintext under the current key and nonce with ad as the
// associated data, appending the result to dst.
func (c *cipherState) encrypt(ad, dst, plaintext []byte) []byte {
	n := c.nonceBytes()
	out := c.aead.Seal(dst, n[:], plaintext, ad)
	c.advance()

	return out
}

// decrypt opens ciphertext under the current key and nonce with ad as the
// associated data, appending the plaintext to dst. The nonce advances
// whether or not the tag verifies, as in BOLT 8; a caller that sees an error
// abandons the connection, so the state after a failure is never used.
func (c *cipherState) decrypt(ad, dst, ciphertext []byte) ([]byte, error) {
	n := c.nonceBytes()
	out, err := c.aead.Open(dst, n[:], ciphertext, ad)
	c.advance()

	return out, err
}

// initializeKey installs key and resets the nonce.
func (c *cipherState) initializeKey(key [keySize]byte) {
	c.secretKey = key
	c.nonce = 0

	// The key is always 32 bytes, so New cannot fail.
	c.aead, _ = chacha20poly1305.New(c.secretKey[:])
}

// initializeKeyWithSalt installs key and the salt used to rotate it.
func (c *cipherState) initializeKeyWithSalt(salt, key [keySize]byte) {
	c.salt = salt
	c.initializeKey(key)
}

// rotateKey replaces the salt and key with the two outputs of
// HKDF(salt, key), as BOLT 8 specifies.
func (c *cipherState) rotateKey() {
	h := hkdf.New(sha256.New, c.secretKey[:], c.salt[:], nil)

	var next [keySize]byte
	_, _ = h.Read(c.salt[:])
	_, _ = h.Read(next[:])

	c.initializeKey(next)
}

// symmetricState is the Noise symmetric state: the chaining key, the
// handshake hash, and the cipher state keyed by the latest temporary key.
type symmetricState struct {
	cipherState

	// chainingKey accumulates every KEM shared secret.
	chainingKey [keySize]byte

	// handshakeHash accumulates every public key, KEM ciphertext and
	// handshake AEAD ciphertext, and is the associated data of every
	// handshake encryption.
	handshakeHash [keySize]byte
}

// initializeSymmetric sets the chaining key and handshake hash to the hash
// of the protocol name and installs an all-zero key. Every protocol name
// this package produces is longer than 32 bytes, so Noise's rule (hash a
// name longer than the hash output) and BOLT 8's (always hash) agree.
func (s *symmetricState) initializeSymmetric(protocolName []byte) {
	s.handshakeHash = sha256.Sum256(protocolName)
	s.chainingKey = s.handshakeHash
	s.initializeKey([keySize]byte{})
}

// mixKey absorbs a shared secret: the chaining key and a new temporary key
// are the two outputs of HKDF(ck, input), and the nonce restarts at zero.
func (s *symmetricState) mixKey(input []byte) {
	h := hkdf.New(sha256.New, input, s.chainingKey[:], nil)

	var tempKey [keySize]byte
	_, _ = h.Read(s.chainingKey[:])
	_, _ = h.Read(tempKey[:])

	s.initializeKey(tempKey)
}

// mixKeyAndHash absorbs a pre-shared key, as Noise's MixKeyAndHash does:
// the three outputs of HKDF(ck, input) are the next chaining key, a value
// mixed into the handshake hash, and a new temporary key.
func (s *symmetricState) mixKeyAndHash(input []byte) {
	h := hkdf.New(sha256.New, input, s.chainingKey[:], nil)

	var tempHash, tempKey [keySize]byte
	_, _ = h.Read(s.chainingKey[:])
	_, _ = h.Read(tempHash[:])
	_, _ = h.Read(tempKey[:])

	s.mixHash(tempHash[:])
	s.initializeKey(tempKey)
}

// mixHash sets the handshake hash to SHA-256(h || data).
func (s *symmetricState) mixHash(data []byte) {
	h := sha256.New()
	h.Write(s.handshakeHash[:])
	h.Write(data)
	h.Sum(s.handshakeHash[:0])
}

// encryptAndHash encrypts plaintext with the handshake hash as associated
// data and absorbs the ciphertext into the hash.
func (s *symmetricState) encryptAndHash(plaintext []byte) []byte {
	ct := s.encrypt(s.handshakeHash[:], nil, plaintext)
	s.mixHash(ct)

	return ct
}

// decryptAndHash reverses encryptAndHash. The hash absorbs the ciphertext
// only if the tag verifies.
func (s *symmetricState) decryptAndHash(ciphertext []byte) ([]byte, error) {
	pt, err := s.decrypt(s.handshakeHash[:], nil, ciphertext)
	if err != nil {
		return nil, err
	}
	s.mixHash(ciphertext)

	return pt, nil
}

// split derives the two transport keys from the final chaining key. The
// first output encrypts from initiator to responder and the second from
// responder to initiator. Both are salted with the chaining key for
// rotation.
func (s *symmetricState) split() (initToResp, respToInit cipherState) {
	h := hkdf.New(sha256.New, nil, s.chainingKey[:], nil)

	var k1, k2 [keySize]byte
	_, _ = h.Read(k1[:])
	_, _ = h.Read(k2[:])

	initToResp.initializeKeyWithSalt(s.chainingKey, k1)
	respToInit.initializeKeyWithSalt(s.chainingKey, k2)

	return initToResp, respToInit
}
