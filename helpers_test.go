package pqnoise

import (
	"crypto/sha3"
	"io"

	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
)

// tb is what the helpers need from a test, so that they serve both
// testing.T and rapid.T.
type tb interface {
	require.TestingT
	Helper()
}

// testVersion is the version byte the tests and vectors use. No suite has
// been assigned a version; 1 is a placeholder, as in pq-sphinx.
const testVersion = 1

// shake returns a deterministic reader: SHAKE-256 absorbing seed.
func shake(seed []byte) io.Reader {
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)

	return h
}

// readN reads n bytes from r.
func readN(t tb, r io.Reader, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	require.NoError(t, err)

	return b
}

// keyFromLabel derives a static key pair deterministically from a label.
func keyFromLabel(t tb, s KEM, label string) kem.PrivateKey {
	t.Helper()

	sk, err := s.DeriveKeyPair(readN(t, shake([]byte(label)),
		s.KeySeedSize()))
	require.NoError(t, err)

	return sk
}

// pair is an initiator and a responder set up to talk to each other, with
// deterministic keys and randomness.
type pair struct {
	params       *Params
	initiator    *Machine
	responder    *Machine
	initStatic   kem.PrivateKey
	respStatic   kem.PrivateKey
	initRandSeed []byte
	respRandSeed []byte
}

// newPair builds a pair for scheme. The label makes the keys and the
// randomness distinct between tests that want them to differ, and equal
// between runs.
func newPair(t tb, s KEM, label string) *pair {
	t.Helper()

	params, err := NewParams(testVersion, s)
	require.NoError(t, err)

	p := &pair{
		params:       params,
		initStatic:   keyFromLabel(t, s, label+"/initiator static"),
		respStatic:   keyFromLabel(t, s, label+"/responder static"),
		initRandSeed: []byte(label + "/initiator randomness"),
		respRandSeed: []byte(label + "/responder randomness"),
	}
	p.reset(t)

	return p
}

// reset rebuilds both machines from the same keys and randomness, so that
// a replayed handshake produces the same acts.
func (p *pair) reset(t tb) {
	t.Helper()

	var err error
	p.initiator, err = NewInitiator(p.params, p.initStatic,
		NewTransportID(p.respStatic.Public()), shake(p.initRandSeed))
	require.NoError(t, err)

	p.responder, err = NewResponder(p.params, p.respStatic,
		shake(p.respRandSeed))
	require.NoError(t, err)
}

// runActs runs the handshake honestly up to and including act n (one to
// four) and returns the acts produced.
func (p *pair) runActs(t tb, n int) [][]byte {
	t.Helper()

	var acts [][]byte
	steps := []func() []byte{
		func() []byte {
			act, err := p.initiator.GenActOne()
			require.NoError(t, err)
			require.NoError(t, p.responder.RecvActOne(act))
			return act
		},
		func() []byte {
			act, err := p.responder.GenActTwo()
			require.NoError(t, err)
			require.NoError(t, p.initiator.RecvActTwo(act))
			return act
		},
		func() []byte {
			act, err := p.initiator.GenActThree()
			require.NoError(t, err)
			require.NoError(t, p.responder.RecvActThree(act))
			return act
		},
		func() []byte {
			act, err := p.responder.GenActFour()
			require.NoError(t, err)
			require.NoError(t, p.initiator.RecvActFour(act))
			return act
		},
	}
	for i := 0; i < n; i++ {
		acts = append(acts, steps[i]())
	}

	return acts
}

// genAct produces act n (one to four) from its sender, assuming the acts
// before it have run.
func (p *pair) genAct(t tb, n int) []byte {
	t.Helper()

	var (
		act []byte
		err error
	)
	switch n {
	case 1:
		act, err = p.initiator.GenActOne()
	case 2:
		act, err = p.responder.GenActTwo()
	case 3:
		act, err = p.initiator.GenActThree()
	case 4:
		act, err = p.responder.GenActFour()
	}
	require.NoError(t, err)

	return act
}

// recvAct delivers act n (one to four) to its receiver.
func (p *pair) recvAct(n int, act []byte) error {
	switch n {
	case 1:
		return p.responder.RecvActOne(act)
	case 2:
		return p.initiator.RecvActTwo(act)
	case 3:
		return p.responder.RecvActThree(act)
	default:
		return p.initiator.RecvActFour(act)
	}
}

// receiver returns the machine that receives act n.
func (p *pair) receiver(n int) *Machine {
	if n%2 == 1 {
		return p.responder
	}

	return p.initiator
}

// The schemes the tests name, as KEMs.
var (
	mlkem512          = FromScheme(kem.MLKEM512)
	mlkem768          = FromScheme(kem.MLKEM768)
	mlkem1024         = FromScheme(kem.MLKEM1024)
	dhkemSecp256k1    = FromScheme(kem.DHKEMSecp256k1)
	secp256k1MLKEM768 = FromScheme(kem.Secp256k1MLKEM768)
	secp384k1MLKEM768 = FromScheme(kem.Secp384k1MLKEM768)
	p521MLKEM768      = FromScheme(kem.P521MLKEM768)
)

// allKEMs returns every pq-sphinx scheme and every hybrid of the hybrid
// package.
func allKEMs() []KEM {
	var all []KEM
	for _, s := range kem.All() {
		all = append(all, FromScheme(s))
	}
	for _, h := range hybrid.All() {
		all = append(all, h)
	}

	return all
}

// kemByName returns the KEM in allKEMs with the given name.
func kemByName(name string) (KEM, bool) {
	for _, k := range allKEMs() {
		if k.Name() == name {
			return k, true
		}
	}

	return nil, false
}
