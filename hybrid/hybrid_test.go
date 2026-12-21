package hybrid

import (
	"bytes"
	"crypto/elliptic"
	"crypto/sha3"
	"math/big"
	"testing"

	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// seed returns n deterministic bytes for a label.
func seed(label string, n int) []byte {
	out := make([]byte, n)
	h := sha3.NewSHAKE256()
	h.Write([]byte(label))
	h.Read(out)

	return out
}

// keyPair derives a key pair for h from a label.
func keyPair(t *testing.T, h *KEM, label string) kem.PrivateKey {
	t.Helper()

	sk, err := h.DeriveKeyPair(seed(label, h.KeySeedSize()))
	require.NoError(t, err)

	return sk
}

// TestRoundTrip checks sizes, that both ends agree on a secret that is the
// ML-KEM secret followed by the packed P-521 point, and that the public key
// parses back to itself.
func TestRoundTrip(t *testing.T) {
	t.Parallel()

	for _, h := range All() {
		t.Run(h.Name(), func(t *testing.T) {
			sk := keyPair(t, h, "round trip")
			pub := sk.Public().Bytes()
			require.Len(t, pub, h.PublicKeySize())
			require.Equal(t, h.mlkem.PublicKeySize()+66,
				h.PublicKeySize())
			require.Equal(t, h.mlkem.CiphertextSize()+66,
				h.CiphertextSize())

			pk, err := h.ParsePublicKey(pub)
			require.NoError(t, err)
			require.Equal(t, pub, pk.Bytes())

			encSeed := seed("enc", h.EncapSeedSize())
			ct, ss, err := h.Encapsulate(pk, encSeed)
			require.NoError(t, err)
			require.Len(t, ct, h.CiphertextSize())
			require.Len(t, ss, 32+66)

			got, err := h.Decapsulate(sk, ct)
			require.NoError(t, err)
			require.Equal(t, ss, got)

			// The halves are ML-KEM's own ciphertext and secret,
			// then the fresh P-521 key and the shared point.
			split := h.mlkem.EncapSeedSize()
			ct1, ss1, err := h.mlkem.Encapsulate(
				sk.(*privateKey).mlkem.Public(), encSeed[:split],
			)
			require.NoError(t, err)
			require.Equal(t, ct1, ct[:len(ct1)])
			require.Equal(t, ss1[:], ss[:32])

			eph, ephPub, err := P521.KeyPair(encSeed[split:])
			require.NoError(t, err)
			require.Equal(t, ephPub, ct[len(ct1):])
			dh, err := P521.DH(eph, pk.(*publicKey).dh)
			require.NoError(t, err)
			require.Equal(t, dh, ss[32:])
		})
	}
}

// TestNames checks the names the protocol name is built from.
func TestNames(t *testing.T) {
	t.Parallel()

	require.Equal(t, "ML-KEM-768+P521packed", MLKEM768P521.Name())
	require.Equal(t, "ML-KEM-1024+P521packed", MLKEM1024P521.Name())
}

// TestParityReachesSecret checks that a public key with its parity bit
// flipped, which is the negated point, gives a different shared secret.
// The draft's x-only P521 would give the same one.
func TestParityReachesSecret(t *testing.T) {
	t.Parallel()

	sk, _, err := P521.KeyPair(seed("parity", 66))
	require.NoError(t, err)
	_, pub, err := P521.KeyPair(seed("parity peer", 66))
	require.NoError(t, err)

	neg := bytes.Clone(pub)
	neg[0] ^= 0x80
	require.True(t, P521.ValidPublicKey(neg))

	a, err := P521.DH(sk, pub)
	require.NoError(t, err)
	b, err := P521.DH(sk, neg)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
	require.Equal(t, a[0]&1, b[0]&1)
	require.Equal(t, a[1:], b[1:])
}

// badPoints are 66-byte strings that are not canonical packed points: a set
// spare bit, an x not below p, and an x with no point on the curve.
func badPoints(t *testing.T) map[string][]byte {
	t.Helper()

	_, pub, err := P521.KeyPair(seed("bad points", 66))
	require.NoError(t, err)

	spare := bytes.Clone(pub)
	spare[0] |= 0x02

	params := elliptic.P521().Params()
	tooBig := params.P.FillBytes(make([]byte, 66))

	// The smallest x for which x^3 - 3x + b is not a square mod p.
	var offCurve []byte
	for x := int64(0); offCurve == nil; x++ {
		bx := big.NewInt(x)
		y2 := new(big.Int).Exp(bx, big.NewInt(3), params.P)
		y2.Sub(y2, new(big.Int).Mul(bx, big.NewInt(3)))
		y2.Add(y2, params.B)
		y2.Mod(y2, params.P)
		if big.Jacobi(y2, params.P) == -1 {
			offCurve = bx.FillBytes(make([]byte, 66))
		}
	}

	return map[string][]byte{
		"spare bit": spare, "x not below p": tooBig,
		"off curve": offCurve,
	}
}

// TestRejectsBadPoints checks that a bad P-521 point is refused as a public
// key half, with kem.ErrPublicKey, and as a ciphertext half, with
// kem.ErrCiphertext, which the handshake reports as a failed tag.
func TestRejectsBadPoints(t *testing.T) {
	t.Parallel()

	h := MLKEM768P521
	sk := keyPair(t, h, "bad points")
	pub := sk.Public().Bytes()
	pk, err := h.ParsePublicKey(pub)
	require.NoError(t, err)
	ct, _, err := h.Encapsulate(pk, seed("enc", h.EncapSeedSize()))
	require.NoError(t, err)

	for name, bad := range badPoints(t) {
		t.Run(name, func(t *testing.T) {
			require.False(t, P521.ValidPublicKey(bad))
			_, err := P521.DH(sk.(*privateKey).dh, bad)
			require.Error(t, err)

			badPub := append(bytes.Clone(pub[:h.mlkem.PublicKeySize()]),
				bad...)
			_, err = h.ParsePublicKey(badPub)
			require.ErrorIs(t, err, kem.ErrPublicKey)

			badCT := append(bytes.Clone(ct[:h.mlkem.CiphertextSize()]),
				bad...)
			_, err = h.Decapsulate(sk, badCT)
			require.ErrorIs(t, err, kem.ErrCiphertext)
		})
	}
}

// TestRejectsBadMLKEMHalf checks that the ML-KEM half of a public key is
// validated too.
func TestRejectsBadMLKEMHalf(t *testing.T) {
	t.Parallel()

	h := MLKEM768P521
	pub := bytes.Clone(keyPair(t, h, "mlkem half").Public().Bytes())

	// A coefficient of 4095, above q, in the first position.
	pub[0], pub[1] = 0xff, pub[1]|0x0f
	_, err := h.ParsePublicKey(pub)
	require.ErrorIs(t, err, kem.ErrPublicKey)
}

// TestRejectsLengths checks every length and type check.
func TestRejectsLengths(t *testing.T) {
	t.Parallel()

	h := MLKEM768P521
	sk := keyPair(t, h, "lengths")
	pk := sk.Public()

	// Inputs shorter than the ML-KEM half: without the length checks the
	// split would panic. Off-by-one lengths are caught as well, by the DH
	// half if not first.
	for _, n := range []int{0, h.KeySeedSize() - 1} {
		_, err := h.DeriveKeyPair(make([]byte, n))
		require.ErrorIs(t, err, kem.ErrSeed)
	}
	for _, n := range []int{0, h.PublicKeySize() - 1} {
		_, err := h.ParsePublicKey(pk.Bytes()[:n])
		require.ErrorIs(t, err, kem.ErrPublicKey)
	}
	for _, n := range []int{0, h.EncapSeedSize() + 1} {
		_, _, err := h.Encapsulate(pk, make([]byte, n))
		require.ErrorIs(t, err, kem.ErrSeed)
	}
	for _, n := range []int{0, h.CiphertextSize() - 1} {
		_, err := h.Decapsulate(sk, make([]byte, n))
		require.ErrorIs(t, err, kem.ErrCiphertext)
	}

	// A key of another instance with the same halves is refused, which
	// only the instance check catches.
	twin := New(kem.MLKEM768, P521)
	twinKey, err := twin.DeriveKeyPair(seed("lengths", twin.KeySeedSize()))
	require.NoError(t, err)
	_, _, err = h.Encapsulate(twinKey.Public(), seed("enc", h.EncapSeedSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
	_, err = h.Decapsulate(twinKey, make([]byte, h.CiphertextSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)

	// A key of the other hybrid, or of a plain ML-KEM, is refused.
	other := keyPair(t, MLKEM1024P521, "lengths")
	_, _, err = h.Encapsulate(other.Public(), seed("enc", h.EncapSeedSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
	_, err = h.Decapsulate(other, make([]byte, h.CiphertextSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
	plain, err := kem.GenerateKey(kem.MLKEM768, bytes.NewReader(
		seed("plain", kem.MLKEM768.KeySeedSize())))
	require.NoError(t, err)
	_, _, err = h.Encapsulate(plain.Public(), seed("enc", h.EncapSeedSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
	_, err = h.Decapsulate(plain, make([]byte, h.CiphertextSize()))
	require.ErrorIs(t, err, kem.ErrKeyType)
}

// TestRejectsBadScalars checks that a P-521 seed giving a zero scalar, or
// one not below the group order, is refused, and that bits above 521 are
// dropped first.
func TestRejectsBadScalars(t *testing.T) {
	t.Parallel()

	_, _, err := P521.KeyPair(make([]byte, 66))
	require.Error(t, err)

	n := elliptic.P521().Params().N.FillBytes(make([]byte, 66))
	_, _, err = P521.KeyPair(n)
	require.Error(t, err)

	// Bits above 521 do not matter: 0xfe in the first byte is cleared.
	one := make([]byte, 66)
	one[65] = 1
	high := bytes.Clone(one)
	high[0] = 0xfe
	a, _, err := P521.KeyPair(one)
	require.NoError(t, err)
	b, _, err := P521.KeyPair(high)
	require.NoError(t, err)
	require.Equal(t, a, b)

	_, _, err = P521.KeyPair(one[1:])
	require.Error(t, err)
	_, _, err = P521.KeyPair(nil)
	require.Error(t, err)

	// The hybrid's key derivation fails on a bad P-521 seed too.
	h := MLKEM768P521
	s := seed("zero scalar", h.KeySeedSize())
	clear(s[h.mlkem.KeySeedSize():])
	_, err = h.DeriveKeyPair(s)
	require.ErrorIs(t, err, kem.ErrSeed)
	pk := keyPair(t, h, "zero scalar").Public()
	e := seed("enc", h.EncapSeedSize())
	clear(e[h.mlkem.EncapSeedSize():])
	_, _, err = h.Encapsulate(pk, e)
	require.ErrorIs(t, err, kem.ErrSeed)
}
