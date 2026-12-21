package pqnoise

import (
	"testing"

	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// TestFromScheme checks the adapter: a nil scheme gives a nil KEM, which
// NewParams refuses, and the adapter passes the scheme's errors through.
func TestFromScheme(t *testing.T) {
	t.Parallel()

	require.Nil(t, FromScheme(nil))
	_, err := NewParams(testVersion, FromScheme(nil))
	require.ErrorIs(t, err, ErrNilScheme)

	other := keyFromLabel(t, mlkem512, "adapter")
	_, _, err = mlkem768.Encapsulate(other.Public(),
		make([]byte, mlkem768.EncapSeedSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
	_, err = mlkem768.Decapsulate(other,
		make([]byte, mlkem768.CiphertextSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
}
