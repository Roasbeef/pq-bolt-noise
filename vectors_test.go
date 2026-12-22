package pqnoise

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"testing"

	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// update rewrites the test vector file from the current implementation.
var update = flag.Bool("update", false, "rewrite testdata/vectors.json")

// vectorsPath is where the test vectors live.
const vectorsPath = "testdata/vectors.json"

// vectorAct is one act and the state both ends hold after it.
type vectorAct struct {
	// Act is the act as sent.
	Act string `json:"act"`

	// ChainingKey is ck after the act has been processed.
	ChainingKey string `json:"chaining_key"`

	// HandshakeHash is h after the act has been processed.
	HandshakeHash string `json:"handshake_hash"`
}

// vectorEncap is one encapsulation of the handshake, with everything the
// KEM computed for it.
type vectorEncap struct {
	// PublicKey is the key encapsulated to.
	PublicKey string `json:"public_key"`

	// Seed is the encapsulation seed, as drawn from the sender's
	// randomness.
	Seed string `json:"seed"`

	// Ciphertext and SharedSecret are what Encapsulate returned.
	Ciphertext   string `json:"ciphertext"`
	SharedSecret string `json:"shared_secret"`
}

// vectorMessage is one transport message.
type vectorMessage struct {
	// From is "initiator" or "responder".
	From string `json:"from"`

	// Index counts the messages that side has sent, from zero.
	Index int `json:"index"`

	// Plaintext is the message.
	Plaintext string `json:"plaintext"`

	// Ciphertext is the encrypted header followed by the encrypted body.
	Ciphertext string `json:"ciphertext"`
}

// vector is one complete handshake and the start of its transport.
type vector struct {
	// Name describes the vector.
	Name string `json:"name"`

	// KEM is the scheme name, as kem.ByName accepts it.
	KEM string `json:"kem"`

	// Version is the version byte of every act.
	Version byte `json:"version"`

	// ProtocolName is the Noise protocol name.
	ProtocolName string `json:"protocol_name"`

	// InitiatorKeySeed and ResponderKeySeed are the seeds the static key
	// pairs are derived from with the scheme's DeriveKeyPair.
	InitiatorKeySeed string `json:"initiator_key_seed"`
	ResponderKeySeed string `json:"responder_key_seed"`

	// InitiatorStatic and ResponderStatic are the static public keys.
	InitiatorStatic string `json:"initiator_static"`
	ResponderStatic string `json:"responder_static"`

	// ResponderTransportID is the responder's transport id, the tagged
	// hash of ResponderStatic and act one's pre-shared key. It is all
	// the initiator is given about the responder.
	ResponderTransportID string `json:"responder_transport_id"`

	// InitiatorRandom is absorbed by SHAKE-256 to give the initiator's
	// randomness: act one's nonce, the key seed of its ephemeral key,
	// then the encapsulation seed of act three.
	InitiatorRandom string `json:"initiator_random"`

	// ResponderRandom is absorbed by SHAKE-256 to give the responder's
	// randomness: the encapsulation seed of act two, then that of act
	// four.
	ResponderRandom string `json:"responder_random"`

	// InitiatorNonce is act one's nonce, the first bytes of the
	// initiator's randomness.
	InitiatorNonce string `json:"initiator_nonce"`

	// InitiatorEphemeralSeed is the key seed of the initiator's ephemeral
	// key, the next bytes of its randomness, and InitiatorEphemeral is
	// the public key derived from it.
	InitiatorEphemeralSeed string `json:"initiator_ephemeral_seed"`
	InitiatorEphemeral     string `json:"initiator_ephemeral"`

	// Encapsulations are those of acts two, three and four, in order: to
	// the initiator's ephemeral key, to the responder's static key, and
	// to the initiator's static key. With the key seeds they record every
	// output of the KEM, so a model without the KEM can replay the run.
	Encapsulations []vectorEncap `json:"encapsulations"`

	// InitialChainingKey and InitialHandshakeHash are ck and h after the
	// protocol name and the prologue.
	InitialChainingKey   string `json:"initial_chaining_key"`
	InitialHandshakeHash string `json:"initial_handshake_hash"`

	// Acts are the four acts in order.
	Acts []vectorAct `json:"acts"`

	// InitiatorSendKey and ResponderSendKey are the transport keys.
	InitiatorSendKey string `json:"initiator_send_key"`
	ResponderSendKey string `json:"responder_send_key"`

	// Messages are selected transport messages. The responder sends one
	// message first, in the flight of act four. The initiator then sends
	// "hello" 1002 times; indexes 0, 1, 500, 501, 1000 and 1001 are
	// listed, which cross both key rotations.
	Messages []vectorMessage `json:"messages"`
}

// vectorSpecs are the inputs the vectors are generated from.
var vectorSpecs = []struct {
	name   string
	scheme KEM
}{
	{name: "ML-KEM-768", scheme: mlkem768},
	{name: "DHKEM-secp384k1+ML-KEM-768", scheme: secp384k1MLKEM768},
	{name: "DHKEM-P521+ML-KEM-768", scheme: p521MLKEM768},
	{name: "ML-KEM-768+P521packed", scheme: hybrid.MLKEM768P521},
}

// generateVector runs a handshake from the given inputs and records it.
func generateVector(t *testing.T, name string, s KEM, version byte,
	initSeed, respSeed, initRand, respRand []byte) vector {

	t.Helper()

	params, err := NewParams(version, s)
	require.NoError(t, err)

	initStatic, err := s.DeriveKeyPair(initSeed)
	require.NoError(t, err)
	respStatic, err := s.DeriveKeyPair(respSeed)
	require.NoError(t, err)

	p := &pair{
		params:       params,
		initStatic:   initStatic,
		respStatic:   respStatic,
		initRandSeed: initRand,
		respRandSeed: respRand,
	}
	p.reset(t)

	hx := hex.EncodeToString
	v := vector{
		Name:                 name,
		KEM:                  s.Name(),
		Version:              version,
		ProtocolName:         ProtocolName(s),
		InitiatorKeySeed:     hx(initSeed),
		ResponderKeySeed:     hx(respSeed),
		InitiatorStatic:      hx(initStatic.Public().Bytes()),
		ResponderStatic:      hx(respStatic.Public().Bytes()),
		ResponderTransportID: NewTransportID(respStatic.Public()).String(),
		InitiatorRandom:      hx(initRand),
		ResponderRandom:      hx(respRand),
		InitialChainingKey:   hx(p.initiator.chainingKey[:]),
		InitialHandshakeHash: hx(p.initiator.handshakeHash[:]),
	}

	for n := 1; n <= 4; n++ {
		act := p.genAct(t, n)
		require.NoError(t, p.recvAct(n, act))

		i, r := p.initiator, p.responder
		require.Equal(t, i.chainingKey, r.chainingKey)
		require.Equal(t, i.handshakeHash, r.handshakeHash)

		v.Acts = append(v.Acts, vectorAct{
			Act:           hx(act),
			ChainingKey:   hx(i.chainingKey[:]),
			HandshakeHash: hx(i.handshakeHash[:]),
		})
	}

	// Redraw the seeds the two machines drew, in the order they drew
	// them, and redo each KEM operation. Act one carries the nonce and the
	// ephemeral key in the clear, and act two its ciphertext, which ties
	// those to the run here; the readers must also end where the
	// machines' did, so the seeds are the ones the run drew. The shared
	// secrets and the encrypted ciphertexts of acts three and four are
	// tied to the run by the Lean check.
	initR, respR := shake(initRand), shake(respRand)
	nonce := readN(t, initR, pskNonceSize)
	v.InitiatorNonce = hx(nonce)
	eSeed := readN(t, initR, s.KeySeedSize())
	eph, err := s.DeriveKeyPair(eSeed)
	require.NoError(t, err)
	v.InitiatorEphemeralSeed = hx(eSeed)
	v.InitiatorEphemeral = hx(eph.Public().Bytes())

	encs := []struct {
		pk   kem.PublicKey
		rand io.Reader
	}{
		{eph.Public(), respR},
		{respStatic.Public(), initR},
		{initStatic.Public(), respR},
	}
	for i, e := range encs {
		seed := readN(t, e.rand, s.EncapSeedSize())
		ct, ss, err := s.Encapsulate(e.pk, seed)
		require.NoError(t, err)

		// Act two carries its ciphertext in the clear.
		if i == 0 {
			require.True(t, bytes.Contains(mustHex(t, v.Acts[1].Act), ct))
		}

		v.Encapsulations = append(v.Encapsulations, vectorEncap{
			PublicKey:    hx(e.pk.Bytes()),
			Seed:         hx(seed),
			Ciphertext:   hx(ct),
			SharedSecret: hx(ss),
		})
	}
	actOne := mustHex(t, v.Acts[0].Act)
	require.Equal(t, nonce, actOne[1:1+pskNonceSize])
	require.Equal(t, eph.Public().Bytes(),
		actOne[1+pskNonceSize:][:s.PublicKeySize()])
	require.Equal(t, readN(t, p.initiator.rand, 32), readN(t, initR, 32))
	require.Equal(t, readN(t, p.responder.rand, 32), readN(t, respR, 32))

	v.InitiatorSendKey = hx(p.initiator.sendCipher.secretKey[:])
	v.ResponderSendKey = hx(p.initiator.recvCipher.secretKey[:])

	var buf bytes.Buffer
	first := []byte("responder speaks first")
	require.NoError(t, p.responder.WriteMessage(&buf, first))
	v.Messages = append(v.Messages, vectorMessage{
		From:       "responder",
		Index:      0,
		Plaintext:  hx(first),
		Ciphertext: hx(buf.Bytes()),
	})
	msg, err := p.initiator.ReadMessage(&buf)
	require.NoError(t, err)
	require.Equal(t, first, msg)

	listed := map[int]bool{0: true, 1: true, 500: true, 501: true,
		1000: true, 1001: true}
	hello := []byte("hello")
	for i := 0; i < 1002; i++ {
		require.NoError(t, p.initiator.WriteMessage(&buf, hello))
		if listed[i] {
			v.Messages = append(v.Messages, vectorMessage{
				From:       "initiator",
				Index:      i,
				Plaintext:  hx(hello),
				Ciphertext: hx(buf.Bytes()),
			})
		}
		msg, err := p.responder.ReadMessage(&buf)
		require.NoError(t, err)
		require.Equal(t, hello, msg)
	}

	return v
}

// mustHex decodes a hex string.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)

	return b
}

// TestVectors reproduces testdata/vectors.json from the inputs it records,
// field by field. With -update it writes the file from vectorSpecs instead.
func TestVectors(t *testing.T) {
	if *update {
		var vs []vector
		for _, spec := range vectorSpecs {
			s := spec.scheme
			label := []byte("pq-bolt-noise vector " + spec.name)
			vs = append(vs, generateVector(t, spec.name, s,
				testVersion,
				readN(t, shake(append(label, " initiator key"...)),
					s.KeySeedSize()),
				readN(t, shake(append(label, " responder key"...)),
					s.KeySeedSize()),
				[]byte("initiator randomness"),
				[]byte("responder randomness"),
			))
		}

		out, err := json.MarshalIndent(vs, "", "  ")
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(vectorsPath,
			append(out, '\n'), 0o644))

		return
	}

	raw, err := os.ReadFile(vectorsPath)
	require.NoError(t, err)

	var vs []vector
	require.NoError(t, json.Unmarshal(raw, &vs))
	require.Len(t, vs, len(vectorSpecs))

	for _, want := range vs {
		t.Run(want.Name, func(t *testing.T) {
			s, ok := kemByName(want.KEM)
			require.True(t, ok, "unknown KEM %q", want.KEM)

			got := generateVector(t, want.Name, s, want.Version,
				mustHex(t, want.InitiatorKeySeed),
				mustHex(t, want.ResponderKeySeed),
				mustHex(t, want.InitiatorRandom),
				mustHex(t, want.ResponderRandom))

			require.Equal(t, want, got)
		})
	}
}
