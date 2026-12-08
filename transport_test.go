package pqnoise

import (
	"bytes"
	"encoding/hex"
	"io"
	"testing"

	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// mustHex32 decodes a 32-byte hex string.
func mustHex32(t *testing.T, s string) [32]byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	require.Len(t, b, 32)

	var out [32]byte
	copy(out[:], b)

	return out
}

// TestBolt8TransportVectors checks the transport layer against the
// "Message Encryption Tests" of BOLT 8's appendix: starting from BOLT 8's
// final chaining key and initiator send key, 1002 messages of "hello" must
// encrypt to the listed ciphertexts, including at the two key rotations.
// The values are copied from BOLT 8, as lnd's brontide test also carries
// them. This is what shows that the symmetric layer is BOLT 8's.
func TestBolt8TransportVectors(t *testing.T) {
	t.Parallel()

	ck := mustHex32(t, "919219dbb2920afa8db80f9a51787a840bcf111ed8d588"+
		"caf9ab4be716e42b01")
	sk := mustHex32(t, "969ab31b4d288cedf6218839b27a3e2140827047f2c0f0"+
		"1bf5c04435d43511a9")

	want := map[int]string{
		0: "cf2b30ddf0cf3f80e7c35a6e6730b59fe802473180f396d88a8fb0" +
			"db8cbcf25d2f214cf9ea1d95",
		1: "72887022101f0b6753e0c7de21657d35a4cb2a1f5cde2650528bbc" +
			"8f837d0f0d7ad833b1a256a1",
		500: "178cb9d7387190fa34db9c2d50027d21793c9bc2d40b1e14dcf3" +
			"0ebeeeb220f48364f7a4c68bf8",
		501: "1b186c57d44eb6de4c057c49940d79bb838a145cb528d6e8fd26" +
			"dbe50a60ca2c104b56b60e45bd",
		1000: "4a2f3cc3b5e78ddb83dcb426d9863d9d9a723b0337c89dd0b00" +
			"5d89f8d3c05c52b76b29b740f09",
		1001: "2ecd8c8a5629d0d02ab457a0fdd0f7b90a192cd46be5ecb6ca5" +
			"70bfc5e268338b1a16cf4ef2d36",
	}

	sender := &Machine{step: stepTransport}
	sender.sendCipher.initializeKeyWithSalt(ck, sk)
	receiver := &Machine{step: stepTransport}
	receiver.recvCipher.initializeKeyWithSalt(ck, sk)

	var buf bytes.Buffer
	for i := 0; i < 1002; i++ {
		require.NoError(t, sender.WriteMessage(&buf, []byte("hello")))
		if w, ok := want[i]; ok {
			require.Equal(t, w, hex.EncodeToString(buf.Bytes()),
				"message %d", i)
		}

		msg, err := receiver.ReadMessage(&buf)
		require.NoError(t, err)
		require.Equal(t, []byte("hello"), msg)
	}
}

// transportPair returns a pair that has finished the handshake.
func transportPair(t *testing.T, label string) *pair {
	t.Helper()

	p := newPair(t, kem.MLKEM768, label)
	p.runActs(t, 4)

	return p
}

// TestMaxMessage checks the largest message in both directions, and that a
// longer one is refused without disturbing the Machine.
func TestMaxMessage(t *testing.T) {
	t.Parallel()

	p := transportPair(t, "max message")
	big := bytes.Repeat([]byte{0xab}, MaxMessageSize)

	for _, dir := range [][2]*Machine{
		{p.initiator, p.responder}, {p.responder, p.initiator},
	} {
		w, r := dir[0], dir[1]
		var buf bytes.Buffer

		require.ErrorIs(t, w.WriteMessage(&buf, append(big, 0)),
			ErrMaxMessageLength)
		require.Zero(t, buf.Len())

		require.NoError(t, w.WriteMessage(&buf, big))
		require.Equal(t, EncHeaderSize+MaxMessageSize+MACSize, buf.Len())

		n, err := r.ReadHeader(&buf)
		require.NoError(t, err)
		require.Equal(t, uint32(MaxMessageSize+MACSize), n)

		msg, err := r.ReadBody(&buf, make([]byte, n))
		require.NoError(t, err)
		require.True(t, bytes.Equal(big, msg))
	}
}

// TestKeyRotation sends messages across the key rotation in both
// directions. Each message uses two nonces, so the key rotates after
// message 499 and again after 999. The test checks that it rotates exactly
// there, on both ends, and that the two ends stay in step.
func TestKeyRotation(t *testing.T) {
	t.Parallel()

	p := transportPair(t, "rotation")

	for _, dir := range [][2]*Machine{
		{p.initiator, p.responder}, {p.responder, p.initiator},
	} {
		w, r := dir[0], dir[1]
		key := w.sendCipher.secretKey
		require.Equal(t, key, r.recvCipher.secretKey)

		var buf bytes.Buffer
		for i := 0; i < 1001; i++ {
			msg := []byte{byte(i), byte(i >> 8)}
			require.NoError(t, w.WriteMessage(&buf, msg))
			got, err := r.ReadMessage(&buf)
			require.NoError(t, err)
			require.Equal(t, msg, got)

			rotated := i == 499 || i == 999
			require.Equal(t, rotated, key != w.sendCipher.secretKey,
				"message %d", i)
			require.Equal(t, w.sendCipher.secretKey,
				r.recvCipher.secretKey)
			key = w.sendCipher.secretKey
		}
	}
}

// TestTamperedMessage checks that a flipped bit in the header or the body
// is refused and leaves the receiver failed.
func TestTamperedMessage(t *testing.T) {
	t.Parallel()

	for _, pos := range []int{0, EncHeaderSize - 1, EncHeaderSize,
		EncHeaderSize + 5 + MACSize - 1} {

		p := transportPair(t, "tampered")
		var buf bytes.Buffer
		require.NoError(t, p.initiator.WriteMessage(&buf, []byte("hello")))
		buf.Bytes()[pos] ^= 1

		_, err := p.responder.ReadMessage(&buf)
		require.ErrorIs(t, err, ErrAuth, "byte %d", pos)
		_, err = p.responder.ReadMessage(&buf)
		require.ErrorIs(t, err, ErrState)

		// A failed header read does not authenticate the initiator.
		if pos < EncHeaderSize {
			_, err = p.responder.RemoteStatic()
			require.ErrorIs(t, err, ErrNotAuthenticated)
		}
	}
}

// TestReadBodyChecks checks the order and length rules of the split read.
func TestReadBodyChecks(t *testing.T) {
	t.Parallel()

	p := transportPair(t, "read body")
	var buf bytes.Buffer
	require.NoError(t, p.initiator.WriteMessage(&buf, []byte("hello")))

	n, err := p.responder.ReadHeader(&buf)
	require.NoError(t, err)

	_, err = p.responder.ReadHeader(&buf)
	require.ErrorIs(t, err, ErrState)

	_, err = p.responder.ReadBody(&buf, make([]byte, n-1))
	require.ErrorIs(t, err, ErrBodyLength)

	msg, err := p.responder.ReadBody(&buf, make([]byte, n))
	require.NoError(t, err)
	require.Equal(t, []byte("hello"), msg)

	_, err = p.responder.ReadBody(&buf, make([]byte, n))
	require.ErrorIs(t, err, ErrState)
}

// failingWriter fails every write.
type failingWriter struct{}

// Write implements io.Writer.
func (failingWriter) Write([]byte) (int, error) {
	return 0, errFail
}

// TestIOErrors checks that an error from the connection is returned and
// leaves the Machine failed, since its nonces can no longer match the
// peer's.
func TestIOErrors(t *testing.T) {
	t.Parallel()

	p := transportPair(t, "io errors")
	require.ErrorIs(t, p.initiator.WriteMessage(failingWriter{}, nil), errFail)
	require.ErrorIs(t, p.initiator.WriteMessage(&bytes.Buffer{}, nil),
		ErrState)

	_, err := p.responder.ReadHeader(bytes.NewReader([]byte{1, 2, 3}))
	require.ErrorIs(t, err, io.ErrUnexpectedEOF)
	_, err = p.responder.ReadHeader(&bytes.Buffer{})
	require.ErrorIs(t, err, ErrState)

	// A body cut short.
	p = transportPair(t, "io errors, body")
	var buf bytes.Buffer
	require.NoError(t, p.initiator.WriteMessage(&buf, []byte("hello")))
	n, err := p.responder.ReadHeader(&buf)
	require.NoError(t, err)
	_, err = p.responder.ReadBody(bytes.NewReader(nil), make([]byte, n))
	require.ErrorIs(t, err, io.EOF)
	_, err = p.responder.ReadHeader(&buf)
	require.ErrorIs(t, err, ErrState)
}
