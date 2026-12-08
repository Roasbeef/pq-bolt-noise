package pqnoise

import (
	"bytes"
	"io"
	"testing"

	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// TestSEECReader checks that the reader depends on both the key and the
// fresh randomness, refuses oversized reads, passes on a failure of the
// fresh source, and drives a handshake.
func TestSEECReader(t *testing.T) {
	t.Parallel()

	var k1, k2 [SEECKeySize]byte
	k2[0] = 1

	read := func(key [SEECKeySize]byte, fresh []byte, n int) []byte {
		out := make([]byte, n)
		_, err := io.ReadFull(NewSEECReader(key, shake(fresh)), out)
		require.NoError(t, err)
		return out
	}

	a := read(k1, []byte("fresh"), 64)
	require.Equal(t, a, read(k1, []byte("fresh"), 64))
	require.NotEqual(t, a, read(k2, []byte("fresh"), 64))
	require.NotEqual(t, a, read(k1, []byte("other"), 64))

	// Two reads from one reader draw different fresh bytes.
	r := NewSEECReader(k1, shake([]byte("fresh")))
	first, second := make([]byte, 32), make([]byte, 32)
	_, err := r.Read(first)
	require.NoError(t, err)
	_, err = r.Read(second)
	require.NoError(t, err)
	require.NotEqual(t, first, second)

	_, err = r.Read(make([]byte, maxSEECRead))
	require.NoError(t, err)
	_, err = r.Read(make([]byte, maxSEECRead+1))
	require.ErrorIs(t, err, ErrSEECRead)

	_, err = NewSEECReader(k1, failingReader{}).Read(make([]byte, 8))
	require.ErrorIs(t, err, errFail)

	// A handshake in which both ends draw through SEEC.
	p := newPair(t, kem.MLKEM768, "seec")
	p.initiator.rand = NewSEECReader(k1, shake([]byte("i")))
	p.responder.rand = NewSEECReader(k2, shake([]byte("r")))
	p.runActs(t, 4)

	var buf bytes.Buffer
	require.NoError(t, p.initiator.WriteMessage(&buf, []byte("hi")))
	msg, err := p.responder.ReadMessage(&buf)
	require.NoError(t, err)
	require.Equal(t, []byte("hi"), msg)
}
