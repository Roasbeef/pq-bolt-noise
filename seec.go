package pqnoise

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// This file is an optional hardening of the handshake's randomness, after
// the static-ephemeral entropy combination (SEEC) of Post Quantum Noise. It
// changes nothing on the wire: a peer cannot tell whether the other end
// uses it. It lives apart from the Machine because it is a property of the
// randomness source, which the Machine takes as an io.Reader.

// SEECKeySize is the length of the long-term secret a SEECReader mixes into
// every read.
const SEECKeySize = 32

// seecInfo separates this use of HKDF from any other use of the key.
var seecInfo = []byte("pq-bolt-noise seec")

// maxSEECRead is the most HKDF-SHA256 can expand in one call.
const maxSEECRead = 255 * sha256.Size

// ErrSEECRead is returned by a SEECReader asked for more bytes than one
// HKDF expansion can produce in a single Read call.
var ErrSEECRead = errors.New("pqnoise: SEEC read longer than 8160 bytes")

// SEECReader draws fresh randomness from an underlying reader and mixes a
// long-term secret into it, so that the output stays unpredictable if
// either the secret is unknown to an attacker or the fresh randomness is
// good. Each Read draws 32 fresh bytes r and returns
// HKDF-SHA256(salt = key, ikm = r, info = "pq-bolt-noise seec").
//
// The construction is argued, not proven. With the key secret, HMAC keyed
// by it is assumed to be a PRF on r, so outputs are pseudorandom as long as
// r never repeats. With the key known and r uniform, HKDF-Extract is
// assumed to extract a uniform key from r.
type SEECReader struct {
	// key is the long-term secret.
	key [SEECKeySize]byte

	// fresh is the underlying randomness source.
	fresh io.Reader
}

// NewSEECReader returns a reader that mixes key into randomness from fresh.
// The key must be generated once, kept as secret as the static KEM key, and
// used for nothing else.
func NewSEECReader(key [SEECKeySize]byte, fresh io.Reader) *SEECReader {
	return &SEECReader{key: key, fresh: fresh}
}

// Read fills p, which may be at most 8160 bytes long.
func (s *SEECReader) Read(p []byte) (int, error) {
	if len(p) > maxSEECRead {
		return 0, ErrSEECRead
	}

	var r [sha256.Size]byte
	if _, err := io.ReadFull(s.fresh, r[:]); err != nil {
		return 0, fmt.Errorf("pqnoise: SEEC fresh randomness: %w", err)
	}

	return io.ReadFull(hkdf.New(sha256.New, r[:], s.key[:], seecInfo), p)
}
