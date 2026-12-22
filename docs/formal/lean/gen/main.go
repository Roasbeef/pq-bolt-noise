// Command gen writes the Lean data file that checks the handshake model
// against the Go implementation.
//
// The file holds two kinds of data. The vectors of testdata/vectors.json,
// copied field by field, with the public key and ciphertext sizes of each
// vector's KEM added from kem.ByName. And known answers for the two
// symmetric primitives the Lean harness implements, HKDF-SHA256 with two
// and with three outputs and ChaCha20-Poly1305, computed here with
// golang.org/x/crypto on fixed inputs that cross the 64-byte block boundary
// of ChaCha20 and the 16-byte block boundary of Poly1305.
//
// The KEM is not run on the Lean side. Instead each vector carries every
// output the KEM gave in its run (the key seeds and public keys, and each
// encapsulation's seed, ciphertext and shared secret), and the Lean side
// replays them, so the act functions of the model run end to end. What the
// Lean side checks from this data is listed in docs/formal/lean/README.md.
//
// It lives apart from the root package so that the root package keeps no
// knowledge of the formal model.
//
// Run it from the repository root:
//
//	go run ./docs/formal/lean/gen > docs/formal/lean/PqNoiseVectors/Data.lean
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"

	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

// vectorAct is one act and the state after it, as testdata/vectors.json
// records it.
type vectorAct struct {
	// Act is the act as sent, in hex.
	Act string `json:"act"`

	// ChainingKey is ck after the act, in hex.
	ChainingKey string `json:"chaining_key"`

	// HandshakeHash is h after the act, in hex.
	HandshakeHash string `json:"handshake_hash"`
}

// vectorEncap is one encapsulation of the run.
type vectorEncap struct {
	// PublicKey, Seed, Ciphertext and SharedSecret are in hex.
	PublicKey    string `json:"public_key"`
	Seed         string `json:"seed"`
	Ciphertext   string `json:"ciphertext"`
	SharedSecret string `json:"shared_secret"`
}

// vectorMessage is one transport message.
type vectorMessage struct {
	// From is "initiator" or "responder".
	From string `json:"from"`

	// Index counts the messages that side has sent, from zero.
	Index int `json:"index"`

	// Plaintext is the message, in hex.
	Plaintext string `json:"plaintext"`

	// Ciphertext is the encrypted header and body, in hex.
	Ciphertext string `json:"ciphertext"`
}

// vector is the part of a vector the Lean check reads.
type vector struct {
	// Name describes the vector.
	Name string `json:"name"`

	// KEM is the scheme name.
	KEM string `json:"kem"`

	// Version is the version byte.
	Version byte `json:"version"`

	// ProtocolName is the Noise protocol name.
	ProtocolName string `json:"protocol_name"`

	// InitiatorKeySeed and ResponderKeySeed are the static key seeds, and
	// InitiatorStatic and ResponderStatic the static public keys, in hex.
	InitiatorKeySeed string `json:"initiator_key_seed"`
	ResponderKeySeed string `json:"responder_key_seed"`
	InitiatorStatic  string `json:"initiator_static"`
	ResponderStatic  string `json:"responder_static"`

	// ResponderTransportID is the responder's transport id, act one's
	// pre-shared key, in hex.
	ResponderTransportID string `json:"responder_transport_id"`

	// InitiatorNonce is act one's nonce, in hex.
	InitiatorNonce string `json:"initiator_nonce"`

	// InitiatorEphemeralSeed and InitiatorEphemeral are the ephemeral key
	// seed and public key, in hex.
	InitiatorEphemeralSeed string `json:"initiator_ephemeral_seed"`
	InitiatorEphemeral     string `json:"initiator_ephemeral"`

	// Encapsulations are those of acts two, three and four: to the
	// initiator's ephemeral key, to the responder's static key, and to the
	// initiator's static key.
	Encapsulations []vectorEncap `json:"encapsulations"`

	// InitialChainingKey and InitialHandshakeHash are ck and h after the
	// protocol name and the prologue, before act one, in hex.
	InitialChainingKey   string `json:"initial_chaining_key"`
	InitialHandshakeHash string `json:"initial_handshake_hash"`

	// Acts are the four acts.
	Acts []vectorAct `json:"acts"`

	// InitiatorSendKey and ResponderSendKey are the transport keys.
	InitiatorSendKey string `json:"initiator_send_key"`
	ResponderSendKey string `json:"responder_send_key"`

	// Messages are the recorded transport messages.
	Messages []vectorMessage `json:"messages"`
}

// pattern returns n bytes counting up from start.
func pattern(start byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = start + byte(i)
	}

	return b
}

// boltNonce is BOLT 8's nonce: four zero bytes and a little-endian counter.
func boltNonce(n uint64) []byte {
	var b [chacha20poly1305.NonceSize]byte
	binary.LittleEndian.PutUint64(b[4:], n)

	return b[:]
}

// writeVectors writes the vectors as a Lean list.
func writeVectors(w io.Writer, vs []vector) error {
	fmt.Fprintln(w, "/-- The vectors of `testdata/vectors.json`. -/")
	fmt.Fprintln(w, "def vectors : List Vector := [")
	for i, v := range vs {
		s, ok := kemSizes(v.KEM)
		if !ok {
			return fmt.Errorf("unknown KEM %q", v.KEM)
		}

		fmt.Fprintf(w, "  { name := %q, version := %d,\n", v.Name, v.Version)
		fmt.Fprintf(w, "    protocolName := %q,\n", v.ProtocolName)
		fmt.Fprintf(w, "    pkSize := %d, ctSize := %d,\n",
			s.PublicKeySize(), s.CiphertextSize())
		fmt.Fprintf(w, "    initKeySeed := %q,\n", v.InitiatorKeySeed)
		fmt.Fprintf(w, "    respKeySeed := %q,\n", v.ResponderKeySeed)
		fmt.Fprintf(w, "    initiatorStatic := %q,\n", v.InitiatorStatic)
		fmt.Fprintf(w, "    responderStatic := %q,\n", v.ResponderStatic)
		fmt.Fprintf(w, "    responderId := %q,\n", v.ResponderTransportID)
		fmt.Fprintf(w, "    nonce := %q,\n", v.InitiatorNonce)
		fmt.Fprintf(w, "    ephSeed := %q,\n", v.InitiatorEphemeralSeed)
		fmt.Fprintf(w, "    ephemeral := %q,\n", v.InitiatorEphemeral)
		fmt.Fprintln(w, "    encs := [")
		for j, e := range v.Encapsulations {
			sep := ","
			if j == len(v.Encapsulations)-1 {
				sep = ""
			}
			fmt.Fprintf(w, "      { pk := %q,\n        seed := %q,\n"+
				"        ct := %q,\n        ss := %q }%s\n", e.PublicKey,
				e.Seed, e.Ciphertext, e.SharedSecret, sep)
		}
		fmt.Fprintln(w, "    ],")
		fmt.Fprintf(w, "    initCk := %q,\n", v.InitialChainingKey)
		fmt.Fprintf(w, "    initH := %q,\n", v.InitialHandshakeHash)
		fmt.Fprintln(w, "    acts := [")
		for j, a := range v.Acts {
			sep := ","
			if j == len(v.Acts)-1 {
				sep = ""
			}
			fmt.Fprintf(w, "      { act := %q,\n        ck := %q,\n"+
				"        h := %q }%s\n", a.Act, a.ChainingKey,
				a.HandshakeHash, sep)
		}
		fmt.Fprintln(w, "    ],")
		fmt.Fprintf(w, "    initSend := %q,\n", v.InitiatorSendKey)
		fmt.Fprintf(w, "    respSend := %q,\n", v.ResponderSendKey)
		fmt.Fprintln(w, "    msgs := [")
		for j, m := range v.Messages {
			sep := ","
			if j == len(v.Messages)-1 {
				sep = ""
			}
			fmt.Fprintf(w, "      { fromInitiator := %t, index := %d,\n"+
				"        pt := %q,\n        ct := %q }%s\n",
				m.From == "initiator", m.Index, m.Plaintext,
				m.Ciphertext, sep)
		}
		sep := ","
		if i == len(vs)-1 {
			sep = ""
		}
		fmt.Fprintf(w, "    ] }%s\n", sep)
	}
	fmt.Fprintln(w, "]")
	fmt.Fprintln(w)

	return nil
}

// writeKATs writes known answers for HKDF-SHA256, with two and with three
// outputs, and ChaCha20-Poly1305.
func writeKATs(w io.Writer) error {
	hx := hex.EncodeToString

	fmt.Fprintln(w, "/-- HKDF-SHA256 known answers: salt, ikm, the two "+
		"halves. -/")
	fmt.Fprintln(w, "def hkdfKATs : List (String × String × String × "+
		"String) := [")
	hkdfCases := []struct{ salt, ikm []byte }{
		{pattern(0, 32), nil},
		{pattern(1, 32), pattern(100, 32)},
		{pattern(7, 32), pattern(9, 200)},
	}
	for i, c := range hkdfCases {
		r := hkdf.New(sha256.New, c.ikm, c.salt, nil)
		var out [64]byte
		if _, err := io.ReadFull(r, out[:]); err != nil {
			return err
		}
		sep := ","
		if i == len(hkdfCases)-1 {
			sep = ""
		}
		fmt.Fprintf(w, "  (%q, %q,\n   %q,\n   %q)%s\n", hx(c.salt),
			hx(c.ikm), hx(out[:32]), hx(out[32:]), sep)
	}
	fmt.Fprintln(w, "]")
	fmt.Fprintln(w)

	// The same inputs with three outputs, as mixKeyAndHash reads them.
	fmt.Fprintln(w, "/-- HKDF-SHA256 known answers with three outputs: salt, "+
		"ikm, the three parts. -/")
	fmt.Fprintln(w, "def hkdf3KATs : List (String × String × String × "+
		"String × String) := [")
	for i, c := range hkdfCases {
		r := hkdf.New(sha256.New, c.ikm, c.salt, nil)
		var out [96]byte
		if _, err := io.ReadFull(r, out[:]); err != nil {
			return err
		}
		sep := ","
		if i == len(hkdfCases)-1 {
			sep = ""
		}
		fmt.Fprintf(w, "  (%q, %q,\n   %q,\n   %q,\n   %q)%s\n",
			hx(c.salt), hx(c.ikm), hx(out[:32]), hx(out[32:64]),
			hx(out[64:]), sep)
	}
	fmt.Fprintln(w, "]")
	fmt.Fprintln(w)

	fmt.Fprintln(w, "/-- ChaCha20-Poly1305 known answers under BOLT 8's "+
		"nonce: key, counter, associated data, plaintext, sealed. -/")
	fmt.Fprintln(w, "def aeadKATs : List (String × Nat × String × String × "+
		"String) := [")
	aeadCases := []struct {
		n       uint64
		ad, msg []byte
	}{
		{0, nil, nil},
		{1, pattern(3, 32), nil},
		{2, nil, pattern(5, 1)},
		{999, pattern(8, 32), pattern(5, 15)},
		{3, nil, pattern(5, 16)},
		{4, pattern(1, 17), pattern(5, 63)},
		{5, nil, pattern(5, 64)},
		{6, nil, pattern(5, 65)},
		{7, pattern(2, 5), pattern(5, 200)},
	}
	key := pattern(42, 32)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return err
	}
	for i, c := range aeadCases {
		out := aead.Seal(nil, boltNonce(c.n), c.msg, c.ad)
		sep := ","
		if i == len(aeadCases)-1 {
			sep = ""
		}
		fmt.Fprintf(w, "  (%q, %d, %q,\n   %q,\n   %q)%s\n", hx(key),
			c.n, hx(c.ad), hx(c.msg), hx(out), sep)
	}
	fmt.Fprintln(w, "]")
	fmt.Fprintln(w)

	return nil
}

func main() {
	raw, err := os.ReadFile("testdata/vectors.json")
	if err != nil {
		log.Fatal(err)
	}
	var vs []vector
	if err := json.Unmarshal(raw, &vs); err != nil {
		log.Fatal(err)
	}

	var b bytes.Buffer
	fmt.Fprintln(&b, "import PqNoiseVectors.Types")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "/-! Generated by `go run ./docs/formal/lean/gen` "+
		"from testdata/vectors.json. Do not edit. -/")
	fmt.Fprintln(&b)
	fmt.Fprintln(&b, "namespace PqNoise.Vectors")
	fmt.Fprintln(&b)
	if err := writeVectors(&b, vs); err != nil {
		log.Fatal(err)
	}
	if err := writeKATs(&b); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintln(&b, "end PqNoise.Vectors")

	if _, err := os.Stdout.Write(b.Bytes()); err != nil {
		log.Fatal(err)
	}
	fmt.Fprintf(os.Stderr, "gen: %d vectors\n", len(vs))
}

// sizer is what the generator needs from a KEM.
type sizer interface {
	PublicKeySize() int
	CiphertextSize() int
}

// kemSizes finds a KEM by name among pq-sphinx's schemes and the hybrid
// package's hybrids.
func kemSizes(name string) (sizer, bool) {
	if s, ok := kem.ByName(name); ok {
		return s, true
	}
	for _, h := range hybrid.All() {
		if h.Name() == name {
			return h, true
		}
	}

	return nil, false
}
