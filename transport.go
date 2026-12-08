package pqnoise

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// This file is BOLT 8's transport framing, unchanged: each message is an
// encrypted two-byte length with its tag, then the encrypted body with its
// tag, each under its own nonce. It is kept apart from the handshake
// because nothing in it changes with the KEM.

const (
	// MaxMessageSize is the largest plaintext a message may carry.
	MaxMessageSize = math.MaxUint16

	// lengthHeaderSize is the length of the plaintext length prefix.
	lengthHeaderSize = 2

	// EncHeaderSize is the length of an encrypted length prefix with its
	// tag.
	EncHeaderSize = lengthHeaderSize + macSize

	// MACSize is the length of the tag on a message body.
	MACSize = macSize
)

var (
	// ErrMaxMessageLength is returned when a message is longer than
	// MaxMessageSize.
	ErrMaxMessageLength = errors.New("pqnoise: message longer than " +
		"65535 bytes")

	// ErrBodyLength is returned when the buffer given to ReadBody is not
	// the length the preceding header announced.
	ErrBodyLength = errors.New("pqnoise: body buffer has the wrong " +
		"length")
)

// expectTransport checks that the handshake is complete.
func (m *Machine) expectTransport() error {
	if m.step != stepTransport {
		return fmt.Errorf("%w: at step %s, not transport", ErrState,
			stepNames[m.step])
	}

	return nil
}

// WriteMessage encrypts p and writes the header and body to w in one call.
// The cipher state advances before the write, so after a write error the
// connection cannot be resumed and the Machine is left failed.
func (m *Machine) WriteMessage(w io.Writer, p []byte) error {
	if err := m.expectTransport(); err != nil {
		return err
	}
	if len(p) > MaxMessageSize {
		return ErrMaxMessageLength
	}

	var length [lengthHeaderSize]byte
	binary.BigEndian.PutUint16(length[:], uint16(len(p)))

	out := make([]byte, 0, EncHeaderSize+len(p)+macSize)
	out = m.sendCipher.encrypt(nil, out, length[:])
	out = m.sendCipher.encrypt(nil, out, p)

	if _, err := w.Write(out); err != nil {
		m.step = stepFailed
		return err
	}

	return nil
}

// ReadHeader reads and decrypts the next length prefix, and returns the
// length of the body that follows, tag included. For a responder, the first
// header that decrypts is what authenticates the initiator, since only the
// holder of the initiator's static key could have derived the key.
func (m *Machine) ReadHeader(r io.Reader) (uint32, error) {
	if err := m.expectTransport(); err != nil {
		return 0, err
	}
	if m.bodyLen != 0 {
		return 0, fmt.Errorf("%w: header read twice", ErrState)
	}

	var header [EncHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		m.step = stepFailed
		return 0, err
	}

	length, err := m.recvCipher.decrypt(nil, nil, header[:])
	if err != nil {
		m.step = stepFailed
		return 0, ErrAuth
	}
	m.peerAuthenticated = true

	m.bodyLen = int(binary.BigEndian.Uint16(length)) + macSize

	return uint32(m.bodyLen), nil
}

// ReadBody reads and decrypts the body announced by the last ReadHeader.
// buf must have exactly the length ReadHeader returned; the plaintext is
// returned in its first bytes.
func (m *Machine) ReadBody(r io.Reader, buf []byte) ([]byte, error) {
	if err := m.expectTransport(); err != nil {
		return nil, err
	}
	if m.bodyLen == 0 {
		return nil, fmt.Errorf("%w: no header read", ErrState)
	}
	if len(buf) != m.bodyLen {
		return nil, ErrBodyLength
	}
	m.bodyLen = 0

	if _, err := io.ReadFull(r, buf); err != nil {
		m.step = stepFailed
		return nil, err
	}

	p, err := m.recvCipher.decrypt(nil, buf[:0], buf)
	if err != nil {
		m.step = stepFailed
		return nil, ErrAuth
	}

	return p, nil
}

// ReadMessage reads one whole message.
func (m *Machine) ReadMessage(r io.Reader) ([]byte, error) {
	n, err := m.ReadHeader(r)
	if err != nil {
		return nil, err
	}

	return m.ReadBody(r, make([]byte, n))
}
