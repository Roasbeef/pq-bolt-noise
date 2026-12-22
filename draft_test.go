package pqnoise

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"hash"
	"os"
	"strings"
	"testing"

	p521 "github.com/roasbeef/libp521"
	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
)

// This file ties the Machine to the Noise ML-KEM draft. The draft's authors
// publish vectors for X1X1psk0+mlkem, one of them with this package's
// cipher and hash, but none with its prologue, its empty payloads or a
// transport id as the pre-shared key. So the check has two steps. refHandshake is a
// second implementation, written from the draft's token rules and sharing
// only the KEM with the package. It reproduces the published vectors, and
// then the Machine has to produce its transcript for every scheme.

// draftVectorsPath holds the vectors copied from the draft's repository.
const draftVectorsPath = "testdata/noise-mlkem-draft.json"

// x1x1Tokens are the messages of X1X1psk0+mlkem: the draft's table for
// X1X1mlkem, with the psk modifier's "psk" at the start of the first
// message and the "r" the draft adds after it. The initiator sends the
// first and the third.
var x1x1Tokens = [][]string{
	{"psk", "r", "e"}, {"ekem", "s"}, {"skem", "s"}, {"skem"},
}

// refSuite is the symmetric half of a Noise protocol name.
type refSuite struct {
	name    string
	newHash func() hash.Hash
	newAEAD func(key []byte) (cipher.AEAD, error)

	// order is the byte order of the counter in a nonce.
	order binary.ByteOrder
}

// refInputs are one handshake's inputs. Seeds are in the order each side
// draws them.
type refInputs struct {
	scheme                 KEM
	prologue               []byte
	initStatic, respStatic kem.PrivateKey
	psk, nonce             []byte
	ephemeralSeed          []byte
	initEncaps, respEncaps [][]byte
	payloads               [][]byte
}

// refState is the state one side holds. The reference runs both sides, so
// that every ciphertext is also decapsulated.
type refState struct {
	suite    *refSuite
	ck, h, k []byte
	n        uint64
}

func (r *refState) mixHash(data []byte) {
	d := r.suite.newHash()
	d.Write(r.h)
	d.Write(data)
	r.h = d.Sum(nil)
}

// refHKDF3 is Noise's HKDF with three outputs, written with HMAC directly.
func refHKDF3(newHash func() hash.Hash, ck, ikm []byte) ([]byte, []byte,
	[]byte) {

	mac := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(newHash, key)
		for _, p := range parts {
			m.Write(p)
		}

		return m.Sum(nil)
	}
	temp := mac(ck, ikm)
	first := mac(temp, []byte{1})
	second := mac(temp, first, []byte{2})

	return first, second, mac(temp, second, []byte{3})
}

// refHKDF is Noise's HKDF with two outputs.
func refHKDF(newHash func() hash.Hash, ck, ikm []byte) ([]byte, []byte) {
	first, second, _ := refHKDF3(newHash, ck, ikm)

	return first, second
}

func (r *refState) mixKey(ikm []byte) {
	r.ck, r.k = refHKDF(r.suite.newHash, r.ck, ikm)
	r.k = r.k[:32]
	r.n = 0
}

func (r *refState) mixKeyAndHash(ikm []byte) {
	var h []byte
	r.ck, h, r.k = refHKDF3(r.suite.newHash, r.ck, ikm)
	r.mixHash(h)
	r.k = r.k[:32]
	r.n = 0
}

// refSeal encrypts under key and counter n, as Noise's CipherState does.
func refSeal(t *testing.T, s *refSuite, key []byte, n uint64, ad,
	plaintext []byte) []byte {

	t.Helper()

	aead, err := s.newAEAD(key)
	require.NoError(t, err)
	var nonce [12]byte
	s.order.PutUint64(nonce[4:], n)

	return aead.Seal(nil, nonce[:], plaintext, ad)
}

// encryptAndHash sends the plaintext as it is while there is no key.
func (r *refState) encryptAndHash(t *testing.T, plaintext []byte) []byte {
	t.Helper()

	out := plaintext
	if r.k != nil {
		out = refSeal(t, r.suite, r.k, r.n, r.h, plaintext)
		r.n++
	}
	r.mixHash(out)

	return out
}

// refHandshake runs X1X1psk0+mlkem and returns the four messages, the
// final handshake hash, and the transport keys of the initiator and the
// responder.
func refHandshake(t *testing.T, s *refSuite, in *refInputs) ([][]byte, []byte,
	[]byte, []byte) {

	t.Helper()

	// A name no longer than the hash is padded with zeros, and a longer
	// one is hashed. The pattern has no pre-message.
	r := &refState{suite: s}
	if size := s.newHash().Size(); len(s.name) <= size {
		r.h = make([]byte, size)
		copy(r.h, s.name)
	} else {
		d := s.newHash()
		d.Write([]byte(s.name))
		r.h = d.Sum(nil)
	}
	r.ck = r.h
	r.mixHash(in.prologue)

	ephemeral, err := in.scheme.DeriveKeyPair(in.ephemeralSeed)
	require.NoError(t, err)

	encaps := [2][][]byte{in.initEncaps, in.respEncaps}
	statics := [2]kem.PrivateKey{in.initStatic, in.respStatic}

	var messages [][]byte
	for i, tokens := range x1x1Tokens {
		sender, receiver := i%2, 1-i%2

		var msg []byte
		for _, token := range tokens {
			switch token {
			case "psk":
				r.mixKeyAndHash(in.psk)

			case "r":
				r.mixHash(in.nonce)
				r.mixKey(in.nonce)
				msg = append(msg, in.nonce...)

			case "e":
				pub := ephemeral.Public().Bytes()
				r.mixHash(pub)
				msg = append(msg, pub...)

			case "s":
				pub := statics[sender].Public().Bytes()
				msg = append(msg, r.encryptAndHash(t, pub)...)

			case "ekem", "skem":
				to := ephemeral
				if token == "skem" {
					to = statics[receiver]
				}
				seed := encaps[sender][0]
				encaps[sender] = encaps[sender][1:]
				ct, ss, err := in.scheme.Encapsulate(
					to.Public(), seed,
				)
				require.NoError(t, err)
				got, err := in.scheme.Decapsulate(to, ct)
				require.NoError(t, err)
				require.Equal(t, ss, got)

				if token == "skem" {
					ct = r.encryptAndHash(t, ct)
				} else {
					r.mixHash(ct)
				}
				msg = append(msg, ct...)
				r.mixKey(ss[:])
			}
		}
		msg = append(msg, r.encryptAndHash(t, in.payloads[i])...)
		messages = append(messages, msg)
	}

	k1, k2 := refHKDF(s.newHash, r.ck, nil)

	return messages, r.h, k1[:32], k2[:32]
}

// draftVector is one entry of the draft's vector file.
type draftVector struct {
	ProtocolName  string   `json:"protocol_name"`
	Prologue      string   `json:"init_prologue"`
	InitStatic    string   `json:"init_static"`
	InitEphemeral string   `json:"init_ephemeral"`
	RespStatic    string   `json:"resp_static"`
	InitPSKs      []string `json:"init_psks"`
	RespPSKs      []string `json:"resp_psks"`
	InitNonces    []string `json:"init_nonces"`
	InitEncaps    []string `json:"init_encaps_randomness"`
	RespEncaps    []string `json:"resp_encaps_randomness"`
	HandshakeHash string   `json:"handshake_hash"`
	Messages      []struct {
		Payload    string `json:"payload"`
		Ciphertext string `json:"ciphertext"`
	} `json:"messages"`
}

// draftSuite builds the suite and the KEM a draft protocol name asks for.
func draftSuite(t *testing.T, name string) (*refSuite, KEM) {
	t.Helper()

	parts := strings.Split(name, "_")
	require.Len(t, parts, 5)
	require.Equal(t, "X1X1psk0+mlkem", parts[1])

	schemes := map[string]KEM{
		"MLKEM768": mlkem768, "MLKEM1024": mlkem1024,
		"MLKEM768+P521":  hybrid.New(kem.MLKEM768, xOnlyP521{}),
		"MLKEM1024+P521": hybrid.New(kem.MLKEM1024, xOnlyP521{}),
	}
	scheme, ok := schemes[parts[2]]
	require.True(t, ok, "KEM %s", parts[2])

	s := &refSuite{name: name}
	switch parts[3] {
	case "ChaChaPoly":
		s.newAEAD = chacha20poly1305.New
		s.order = binary.LittleEndian

	case "AESGCM":
		s.newAEAD = func(key []byte) (cipher.AEAD, error) {
			block, err := aes.NewCipher(key)
			if err != nil {
				return nil, err
			}

			return cipher.NewGCM(block)
		}
		s.order = binary.BigEndian

	default:
		t.Fatalf("cipher %s", parts[3])
	}

	switch parts[4] {
	case "BLAKE2s":
		s.newHash = func() hash.Hash {
			h, err := blake2s.New256(nil)
			require.NoError(t, err)

			return h
		}

	case "BLAKE2b":
		s.newHash = func() hash.Hash {
			h, err := blake2b.New512(nil)
			require.NoError(t, err)

			return h
		}

	case "SHA256":
		s.newHash = sha256.New

	case "SHA512":
		s.newHash = sha512.New

	default:
		t.Fatalf("hash %s", parts[4])
	}

	return s, scheme
}

// TestReferenceMatchesDraftVectors reproduces the draft's published
// X1X1psk0+mlkem vectors with the reference: all four handshake messages,
// the handshake hash and the transport messages.
func TestReferenceMatchesDraftVectors(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(draftVectorsPath)
	require.NoError(t, err)
	var file struct {
		Vectors []draftVector `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &file))
	require.Len(t, file.Vectors, 4)

	unhex := func(in []string) [][]byte {
		var out [][]byte
		for _, s := range in {
			out = append(out, mustHex(t, s))
		}

		return out
	}

	for _, v := range file.Vectors {
		t.Run(v.ProtocolName, func(t *testing.T) {
			suite, scheme := draftSuite(t, v.ProtocolName)
			initStatic, err := scheme.DeriveKeyPair(
				mustHex(t, v.InitStatic),
			)
			require.NoError(t, err)
			respStatic, err := scheme.DeriveKeyPair(
				mustHex(t, v.RespStatic),
			)
			require.NoError(t, err)
			require.Equal(t, v.InitPSKs, v.RespPSKs)
			require.Len(t, v.InitPSKs, 1)
			require.Len(t, v.InitNonces, 1)

			require.Len(t, v.Messages, 8)
			var payloads [][]byte
			for _, m := range v.Messages {
				payloads = append(payloads, mustHex(t, m.Payload))
			}

			msgs, h, initKey, respKey := refHandshake(t, suite,
				&refInputs{
					scheme:        scheme,
					prologue:      mustHex(t, v.Prologue),
					initStatic:    initStatic,
					respStatic:    respStatic,
					psk:           mustHex(t, v.InitPSKs[0]),
					nonce:         mustHex(t, v.InitNonces[0]),
					ephemeralSeed: mustHex(t, v.InitEphemeral),
					initEncaps:    unhex(v.InitEncaps),
					respEncaps:    unhex(v.RespEncaps),
					payloads:      payloads[:4],
				})
			for i := 4; i < 8; i++ {
				key := initKey
				if i%2 == 1 {
					key = respKey
				}
				msgs = append(msgs, refSeal(t, suite, key,
					uint64(i-4)/2, nil, payloads[i]))
			}

			for i, m := range v.Messages {
				require.Equal(t, m.Ciphertext,
					hex.EncodeToString(msgs[i]),
					"message %d", i)
			}
			require.Equal(t, v.HandshakeHash,
				hex.EncodeToString(h))
		})
	}
}

// TestMachineMatchesReference checks that, for every scheme, the acts after
// their version byte, the handshake hash and the transport keys are those of
// the reference under this package's name, hash, cipher and prologue, with
// the responder's transport id as the pre-shared key. With the test above,
// this is what makes the Machine the draft's X1X1psk0+mlkem.
func TestMachineMatchesReference(t *testing.T) {
	t.Parallel()

	for _, s := range allKEMs() {
		t.Run(s.Name(), func(t *testing.T) {
			t.Parallel()

			p := newPair(t, s, "reference")
			acts := p.runActs(t, 4)

			initRand := shake(p.initRandSeed)
			respRand := shake(p.respRandSeed)
			id := NewTransportID(p.respStatic.Public())
			in := &refInputs{
				scheme:        s,
				prologue:      []byte("lightning"),
				initStatic:    p.initStatic,
				respStatic:    p.respStatic,
				psk:           id[:],
				nonce:         readN(t, initRand, pskNonceSize),
				ephemeralSeed: readN(t, initRand, s.KeySeedSize()),
				initEncaps: [][]byte{
					readN(t, initRand, s.EncapSeedSize()),
				},
				respEncaps: [][]byte{
					readN(t, respRand, s.EncapSeedSize()),
					readN(t, respRand, s.EncapSeedSize()),
				},
				payloads: make([][]byte, 4),
			}
			msgs, h, initKey, respKey := refHandshake(t, &refSuite{
				name:    ProtocolName(s),
				newHash: sha256.New,
				newAEAD: chacha20poly1305.New,
				order:   binary.LittleEndian,
			}, in)

			for i, act := range acts {
				require.EqualValues(t, testVersion, act[0])
				require.Equal(t, msgs[i], act[1:], "act %d", i+1)
			}
			require.Equal(t, h, p.initiator.handshakeHash[:])
			require.Equal(t, h, p.responder.handshakeHash[:])
			require.Equal(t, initKey,
				p.initiator.sendCipher.secretKey[:])
			require.Equal(t, respKey,
				p.initiator.recvCipher.secretKey[:])
		})
	}
}

// TestProtocolName pins the names the draft gives the plain ML-KEM suites,
// and checks that no two schemes share a name.
func TestProtocolName(t *testing.T) {
	t.Parallel()

	require.Equal(t, "Noise_X1X1psk0+mlkem_MLKEM768_ChaChaPoly_SHA256",
		ProtocolName(mlkem768))
	require.Equal(t, "Noise_X1X1psk0+mlkem_MLKEM1024_ChaChaPoly_SHA256",
		ProtocolName(mlkem1024))

	seen := make(map[string]string)
	for _, s := range allKEMs() {
		name := ProtocolName(s)
		require.Empty(t, seen[name], "%s and %s", s.Name(), seen[name])
		seen[name] = s.Name()
		require.Greater(t, len(name), sha256.Size)
	}
}

// xOnlyP521 is the draft's P521: points and shared secrets are the x
// coordinate alone. libp521's packed form is x with the parity of y in the
// top bit, so x alone is the packed form of the point with even y, and the x
// of a shared point is its packed form with that bit cleared. It exists so
// that the draft's P-521 vectors check the hybrid package's layout; the
// package itself uses hybrid.P521, which keeps the parity.
type xOnlyP521 struct{}

// Name is the draft's name for the function.
func (xOnlyP521) Name() string { return "P521" }

// PublicKeySize is the size of an x coordinate.
func (xOnlyP521) PublicKeySize() int { return p521.PubKeyBytesLenPacked }

// SecretKeySize is the size of a scalar.
func (xOnlyP521) SecretKeySize() int { return p521.PrivKeyBytesLen }

// KeyPair derives the key pair as hybrid.P521 does and drops the parity.
func (xOnlyP521) KeyPair(seed []byte) ([]byte, []byte, error) {
	secret, pub, err := hybrid.P521.KeyPair(seed)
	if err != nil {
		return nil, nil, err
	}
	pub[0] &= 1

	return secret, pub, nil
}

// ValidPublicKey accepts an x coordinate with a point on the curve.
func (xOnlyP521) ValidPublicKey(pub []byte) bool {
	return pub[0] < 2 && hybrid.P521.ValidPublicKey(pub)
}

// DH returns the x coordinate of the shared point.
func (xOnlyP521) DH(secret, pub []byte) ([]byte, error) {
	if pub[0] > 1 {
		return nil, kem.ErrPublicKey
	}
	ss, err := hybrid.P521.DH(secret, pub)
	if err != nil {
		return nil, err
	}
	ss[0] &= 1

	return ss, nil
}
