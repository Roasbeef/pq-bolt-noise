package pqnoise

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"testing"

	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
	"github.com/stretchr/testify/require"
	"pgregory.net/rapid"
)

// TestHandshakeAllSchemes runs the handshake for every implemented scheme
// and checks that both ends derive the same state, that the acts have the
// lengths the spec's formulas give, and that messages flow both ways.
func TestHandshakeAllSchemes(t *testing.T) {
	t.Parallel()

	for _, s := range allKEMs() {
		t.Run(s.Name(), func(t *testing.T) {
			t.Parallel()

			p := newPair(t, s, "all schemes")
			acts := p.runActs(t, 4)

			// The spec's formulas, written out here from P and C
			// rather than taken from Params.
			P, C := s.PublicKeySize(), s.CiphertextSize()
			require.Len(t, acts[0], 1+16+P+16)
			require.Len(t, acts[1], 1+C+P+16+16)
			require.Len(t, acts[2], 1+C+16+P+16+16)
			require.Len(t, acts[3], 1+C+16+16)
			require.Equal(t, 4+16+3*C+3*P+128,
				p.params.HandshakeSize())

			i, r := p.initiator, p.responder
			require.Equal(t, i.chainingKey, r.chainingKey)
			require.Equal(t, i.handshakeHash, r.handshakeHash)
			require.Equal(t, i.sendCipher.secretKey,
				r.recvCipher.secretKey)
			require.Equal(t, i.recvCipher.secretKey,
				r.sendCipher.secretKey)
			require.NotEqual(t, i.sendCipher.secretKey,
				i.recvCipher.secretKey)

			// The responder's first message travels with act four,
			// then the initiator answers.
			var buf bytes.Buffer
			require.NoError(t, r.WriteMessage(&buf, []byte("init r")))
			msg, err := i.ReadMessage(&buf)
			require.NoError(t, err)
			require.Equal(t, []byte("init r"), msg)

			require.NoError(t, i.WriteMessage(&buf, []byte("init i")))
			msg, err = r.ReadMessage(&buf)
			require.NoError(t, err)
			require.Equal(t, []byte("init i"), msg)

			got, err := r.RemoteStatic()
			require.NoError(t, err)
			require.Equal(t, p.initStatic.Public().Bytes(), got.Bytes())

			got, err = i.RemoteStatic()
			require.NoError(t, err)
			require.Equal(t, p.respStatic.Public().Bytes(), got.Bytes())
		})
	}
}

// TestDeterministic checks that the same keys and randomness give the same
// acts, which the vectors depend on, and that different randomness gives
// different ones.
func TestDeterministic(t *testing.T) {
	t.Parallel()

	p := newPair(t, mlkem768, "deterministic")
	first := p.runActs(t, 4)
	p.reset(t)
	require.Equal(t, first, p.runActs(t, 4))

	q := newPair(t, mlkem768, "deterministic, other")
	require.NotEqual(t, first[0], q.runActs(t, 1)[0])
}

// flipSchemes are the schemes the bit flip property runs on: implicit
// rejection, explicit rejection, a pq-sphinx hybrid of the two, and a draft
// hybrid, whose packed P-521 half rejects a flip into its spare bits
// explicitly.
var flipSchemes = []KEM{
	mlkem768, dhkemSecp256k1, secp256k1MLKEM768, hybrid.MLKEM768P521,
}

// checkFlip replays the handshake up to act n, flips one bit of it, and
// checks that the receiver rejects it with the error the spec names and is
// left failed.
func checkFlip(t tb, p *pair, n, bit int) {
	p.reset(t)
	p.runActs(t, n-1)

	act := p.genAct(t, n)
	act[bit/8] ^= 1 << (bit % 8)

	err := p.recvAct(n, act)
	if bit < 8 {
		require.ErrorIs(t, err, ErrVersion, "act %d bit %d", n, bit)
	} else {
		require.ErrorIs(t, err, ErrAuth, "act %d bit %d", n, bit)
	}

	require.ErrorIs(t, p.recvAct(n, act), ErrState)
}

// TestBitFlipProperty checks that a single flipped bit anywhere in any act
// is rejected, for randomly drawn schemes, acts and bits.
func TestBitFlipProperty(t *testing.T) {
	t.Parallel()

	pairs := make([]*pair, len(flipSchemes))
	for i, s := range flipSchemes {
		pairs[i] = newPair(t, s, "bit flips")
	}

	rapid.Check(t, func(rt *rapid.T) {
		p := pairs[rapid.IntRange(0, len(pairs)-1).Draw(rt, "scheme")]
		n := rapid.IntRange(1, 4).Draw(rt, "act")

		sizes := []int{
			p.params.ActOneSize(), p.params.ActTwoSize(),
			p.params.ActThreeSize(), p.params.ActFourSize(),
		}
		bit := rapid.IntRange(0, 8*sizes[n-1]-1).Draw(rt, "bit")

		checkFlip(rt, p, n, bit)
	})
}

// TestBitFlipFields flips the first and last bit of every field of every
// act, so that each field, the tags included, is hit whatever the sampling
// above happens to draw.
func TestBitFlipFields(t *testing.T) {
	t.Parallel()

	for _, s := range flipSchemes {
		p := newPair(t, s, "field flips")
		P, C := s.PublicKeySize(), s.CiphertextSize()

		// The fields of each act, as lengths in order.
		fields := [][]int{
			{1, pskNonceSize, P, macSize},
			{1, C, P + macSize, macSize},
			{1, C + macSize, P + macSize, macSize},
			{1, C + macSize, macSize},
		}
		for i, lengths := range fields {
			start := 0
			for _, l := range lengths {
				checkFlip(t, p, i+1, 8*start)
				checkFlip(t, p, i+1, 8*(start+l)-1)
				start += l
			}
		}
	}
}

// TestBitFlipExhaustive flips every bit of every act for the smallest
// scheme, where a flipped ciphertext is often not a valid point and the
// rejection is explicit.
func TestBitFlipExhaustive(t *testing.T) {
	t.Parallel()

	if testing.Short() {
		t.Skip("exhaustive bit flips")
	}

	p := newPair(t, dhkemSecp256k1, "exhaustive flips")
	sizes := []int{
		p.params.ActOneSize(), p.params.ActTwoSize(),
		p.params.ActThreeSize(), p.params.ActFourSize(),
	}
	for n := 1; n <= 4; n++ {
		for bit := 0; bit < 8*sizes[n-1]; bit++ {
			checkFlip(t, p, n, bit)
		}
	}
}

// TestWrongTransportID checks that an initiator that has the wrong
// transport id for the responder fails act one, and that the responder,
// which must then send nothing, has nothing to send.
func TestWrongTransportID(t *testing.T) {
	t.Parallel()

	for _, s := range flipSchemes {
		p := newPair(t, s, "wrong id")
		other := keyFromLabel(t, s, "someone else")

		var err error
		p.initiator, err = NewInitiator(p.params, p.initStatic,
			NewTransportID(other.Public()), shake(p.initRandSeed))
		require.NoError(t, err)

		act, err := p.initiator.GenActOne()
		require.NoError(t, err)
		require.ErrorIs(t, p.responder.RecvActOne(act), ErrAuth)

		_, err = p.responder.GenActTwo()
		require.ErrorIs(t, err, ErrState)
	}
}

// impostor returns a responder that holds its own static key but answers
// act one for the transport id of p's responder, as anyone who knows that
// id can.
func impostor(t tb, p *pair) *Machine {
	t.Helper()

	m, err := NewResponder(p.params,
		keyFromLabel(t, p.params.scheme, "impostor"),
		shake([]byte("impostor randomness")))
	require.NoError(t, err)
	m.id = NewTransportID(p.respStatic.Public())

	return m
}

// TestImpostorOwnKey has an impostor that knows the responder's transport
// id answer act one with act two under its own static key. The initiator
// must refuse act two with ErrTransportID and never build act three, which
// would carry its static key to the impostor.
func TestImpostorOwnKey(t *testing.T) {
	t.Parallel()

	for _, s := range flipSchemes {
		p := newPair(t, s, "impostor, own key")
		m := impostor(t, p)

		act, err := p.initiator.GenActOne()
		require.NoError(t, err)
		require.NoError(t, m.RecvActOne(act))
		act, err = m.GenActTwo()
		require.NoError(t, err)

		err = p.initiator.RecvActTwo(act)
		require.ErrorIs(t, err, ErrTransportID)
		require.False(t, errors.Is(err, ErrAuth))

		_, err = p.initiator.GenActThree()
		require.ErrorIs(t, err, ErrState)
	}
}

// TestImpostorVictimKey has an impostor send act two with the real
// responder's static public key, which it knows, under keys it computed
// itself. The initiator accepts act two, as it must, since nothing in act
// two needs the responder's private key. But act three is sealed under a
// secret only that key recovers: the impostor cannot read the initiator's
// static key in it, and cannot build an act four the initiator accepts.
func TestImpostorVictimKey(t *testing.T) {
	t.Parallel()

	for _, s := range flipSchemes {
		p := newPair(t, s, "impostor, victim key")
		m := impostor(t, p)

		act, err := p.initiator.GenActOne()
		require.NoError(t, err)
		require.NoError(t, m.RecvActOne(act))

		// Act two, by hand, with the victim's key in place of its own.
		ct, ss, err := encapsulate(s, m.rand, m.remoteEphemeral)
		require.NoError(t, err)
		m.mixHash(ct)
		m.mixKey(ss)
		act = append([]byte{testVersion}, ct...)
		act = append(act,
			m.encryptAndHash(p.respStatic.Public().Bytes())...)
		act = append(act, m.encryptAndHash(nil)...)
		m.step = stepActThree

		require.NoError(t, p.initiator.RecvActTwo(act))
		_, err = p.initiator.RemoteStatic()
		require.ErrorIs(t, err, ErrNotAuthenticated)

		act, err = p.initiator.GenActThree()
		require.NoError(t, err)

		// The impostor reads the ciphertext field, which is under a
		// key it has, but decapsulating with its own key gives the
		// wrong secret, and the static key does not open.
		require.ErrorIs(t, m.RecvActThree(act), ErrAuth)

		// Its best act four is built without act three's secret. The
		// rest of act three goes into its transcript first, so the
		// only thing it gets wrong is the key.
		first := 1 + s.CiphertextSize() + macSize
		second := first + s.PublicKeySize() + macSize
		m.mixHash(act[first:second])
		m.mixHash(act[second:])
		m.mixKey(make([]byte, 32))
		forged := []byte{testVersion}
		forged = append(forged, m.encryptAndHash(make([]byte,
			s.CiphertextSize()))...)
		forged = append(forged, m.encryptAndHash(nil)...)
		require.ErrorIs(t, p.initiator.RecvActFour(forged), ErrAuth)
	}
}

// TestMismatchedParams checks that the version byte and the scheme name
// are both bound in: a responder with another version rejects the version,
// and one whose protocol name differs fails the tag.
func TestMismatchedParams(t *testing.T) {
	t.Parallel()

	p := newPair(t, mlkem768, "mismatched params")
	act := p.runActs(t, 1)[0]

	other, err := NewParams(testVersion+1, mlkem768)
	require.NoError(t, err)
	resp, err := NewResponder(other, p.respStatic, nil)
	require.NoError(t, err)
	require.ErrorIs(t, resp.RecvActOne(act), ErrVersion)

	// Same version and key, different protocol name.
	renamed := *p.params
	renamed.protocolName = []byte(
		"Noise_X1X1psk0+mlkem_other_ChaChaPoly_SHA256",
	)
	resp, err = NewResponder(&renamed, p.respStatic, nil)
	require.NoError(t, err)
	require.ErrorIs(t, resp.RecvActOne(act), ErrAuth)
}

// TestActLengths checks that every act reader rejects a truncated, an
// overlong and an empty act, before looking at anything else.
func TestActLengths(t *testing.T) {
	t.Parallel()

	p := newPair(t, mlkem768, "act lengths")
	acts := p.runActs(t, 4)

	for n := 1; n <= 4; n++ {
		honest := acts[n-1]
		bad := [][]byte{
			honest[:len(honest)-1],
			append(append([]byte{}, honest...), 0),
			nil,
		}
		for _, act := range bad {
			p.reset(t)
			p.runActs(t, n-1)
			p.genAct(t, n)
			require.ErrorIs(t, p.recvAct(n, act), ErrActSize,
				"act %d, %d bytes", n, len(act))
		}
	}
}

// TestOutOfOrder checks that every method refuses to run in the wrong
// role, at the wrong step, twice, or after a failure, and that none of
// them panics.
func TestOutOfOrder(t *testing.T) {
	t.Parallel()

	p := newPair(t, mlkem768, "out of order")
	acts := p.runActs(t, 4)

	type call func(m *Machine) error
	gen := func(f func(*Machine) ([]byte, error)) call {
		return func(m *Machine) error {
			_, err := f(m)
			return err
		}
	}
	recv := func(f func(*Machine, []byte) error, act []byte) call {
		return func(m *Machine) error {
			return f(m, act)
		}
	}
	calls := map[string]call{
		"GenActOne":    gen((*Machine).GenActOne),
		"RecvActOne":   recv((*Machine).RecvActOne, acts[0]),
		"GenActTwo":    gen((*Machine).GenActTwo),
		"RecvActTwo":   recv((*Machine).RecvActTwo, acts[1]),
		"GenActThree":  gen((*Machine).GenActThree),
		"RecvActThree": recv((*Machine).RecvActThree, acts[2]),
		"GenActFour":   gen((*Machine).GenActFour),
		"RecvActFour":  recv((*Machine).RecvActFour, acts[3]),
		"WriteMessage": func(m *Machine) error {
			return m.WriteMessage(&bytes.Buffer{}, nil)
		},
		"ReadHeader": func(m *Machine) error {
			_, err := m.ReadHeader(bytes.NewReader(nil))
			return err
		},
		"ReadBody": func(m *Machine) error {
			_, err := m.ReadBody(bytes.NewReader(nil), nil)
			return err
		},
	}

	// The one call each side may make at each step. Every other call
	// must fail with ErrState and leave the Machine where it was.
	initiatorOrder := []string{
		"GenActOne", "RecvActTwo", "GenActThree", "RecvActFour",
	}
	responderOrder := []string{
		"RecvActOne", "GenActTwo", "RecvActThree", "GenActFour",
	}

	for step := 0; step <= 4; step++ {
		p.reset(t)
		p.runActs(t, step)

		for name, c := range calls {
			// At the transport step the message calls are valid,
			// except ReadBody, which needs a header first.
			if step == 4 && (name == "WriteMessage" ||
				name == "ReadHeader") {
				continue
			}

			for _, side := range []struct {
				role  string
				m     *Machine
				order []string
			}{
				{"initiator", p.initiator, initiatorOrder},
				{"responder", p.responder, responderOrder},
			} {
				if step < 4 && name == side.order[step] {
					continue
				}

				before := side.m.step
				require.ErrorIs(t, c(side.m), ErrState,
					"%s %s at step %d", side.role, name, step)
				require.Equal(t, before, side.m.step)
			}
		}
	}

	// A failure is terminal.
	p.reset(t)
	require.ErrorIs(t, p.responder.RecvActOne(acts[0][:10]), ErrActSize)
	require.ErrorIs(t, p.responder.RecvActOne(acts[0]), ErrState)
	_, err := p.responder.GenActTwo()
	require.ErrorIs(t, err, ErrState)
}

// TestConstructorErrors checks the constructors' refusals.
func TestConstructorErrors(t *testing.T) {
	t.Parallel()

	s := mlkem768
	params, err := NewParams(testVersion, s)
	require.NoError(t, err)
	sk := keyFromLabel(t, s, "constructor")
	other := keyFromLabel(t, mlkem512, "constructor")
	id := NewTransportID(sk.Public())

	_, err = NewParams(0, nil)
	require.ErrorIs(t, err, ErrNilScheme)

	_, err = NewInitiator(nil, sk, id, nil)
	require.ErrorIs(t, err, ErrNilScheme)
	_, err = NewResponder(nil, sk, nil)
	require.ErrorIs(t, err, ErrNilScheme)

	_, err = NewInitiator(params, nil, id, nil)
	require.ErrorIs(t, err, ErrKeys)
	_, err = NewResponder(params, nil, nil)
	require.ErrorIs(t, err, ErrKeys)

	_, err = NewInitiator(params, other, id, nil)
	require.ErrorIs(t, err, ErrKeys)
	_, err = NewResponder(params, other, nil)
	require.ErrorIs(t, err, ErrKeys)

	require.Equal(t, byte(testVersion), params.Version())
	require.Equal(t, s, params.KEM())
}

// TestTransportID pins the transport id to BIP 340's tagged hash with the
// tag "lightning/transport_id", computed here without the package's code,
// and checks that the responder uses its own.
func TestTransportID(t *testing.T) {
	t.Parallel()

	sk := keyFromLabel(t, mlkem768, "transport id")
	tag := sha256.Sum256([]byte("lightning/transport_id"))
	want := sha256.Sum256(append(append(tag[:], tag[:]...),
		sk.Public().Bytes()...))

	id := NewTransportID(sk.Public())
	require.Equal(t, want[:], id[:])
	require.Equal(t, hex.EncodeToString(want[:]), id.String())

	params, err := NewParams(testVersion, mlkem768)
	require.NoError(t, err)
	m, err := NewResponder(params, sk, nil)
	require.NoError(t, err)
	require.Equal(t, id, m.id)

	other := keyFromLabel(t, mlkem768, "transport id, other")
	require.NotEqual(t, id, NewTransportID(other.Public()))
}

// TestRemoteStaticGate checks when each end learns the other's static key:
// the initiator after act four, though it has the key from act two, and
// the responder only after it has read a transport message.
func TestRemoteStaticGate(t *testing.T) {
	t.Parallel()

	p := newPair(t, mlkem768, "gate")

	_, err := p.initiator.RemoteStatic()
	require.ErrorIs(t, err, ErrNotAuthenticated)

	for n := 1; n <= 3; n++ {
		act := p.genAct(t, n)
		require.NoError(t, p.recvAct(n, act))
		_, err = p.initiator.RemoteStatic()
		require.ErrorIs(t, err, ErrNotAuthenticated, "after act %d", n)
	}

	act := p.genAct(t, 4)
	require.NoError(t, p.recvAct(4, act))
	got, err := p.initiator.RemoteStatic()
	require.NoError(t, err)
	require.Equal(t, p.respStatic.Public().Bytes(), got.Bytes())

	// The responder has the claimed key, but must not report it yet,
	// even after it has sent its own first message.
	var buf bytes.Buffer
	require.NoError(t, p.responder.WriteMessage(&buf, []byte("init")))
	_, err = p.responder.RemoteStatic()
	require.ErrorIs(t, err, ErrNotAuthenticated)

	_, err = p.initiator.ReadMessage(&buf)
	require.NoError(t, err)
	require.NoError(t, p.initiator.WriteMessage(&buf, []byte("init")))
	_, err = p.responder.ReadMessage(&buf)
	require.NoError(t, err)

	got, err = p.responder.RemoteStatic()
	require.NoError(t, err)
	require.Equal(t, p.initStatic.Public().Bytes(), got.Bytes())
}

// buildActThree is act three from the initiator's state after act two,
// with any static key in place of its own.
func buildActThree(t tb, p *pair, static []byte) []byte {
	t.Helper()

	i := p.initiator
	ct, ss, err := encapsulate(p.params.scheme, shake([]byte("enc")),
		i.remoteStatic)
	require.NoError(t, err)

	act := []byte{testVersion}
	act = append(act, i.encryptAndHash(ct)...)
	i.mixKey(ss)
	act = append(act, i.encryptAndHash(static)...)
	act = append(act, i.encryptAndHash(nil)...)
	i.step = stepActFour

	return act
}

// TestInitiatorImpersonation has an attacker that knows the victim's static
// public key, but not its private key, claim it in act three. The responder
// accepts act three, as it must, but the attacker cannot produce a message
// the responder will read, so the responder never reports the victim as
// its peer.
func TestInitiatorImpersonation(t *testing.T) {
	t.Parallel()

	s := mlkem768
	p := newPair(t, s, "impersonation")
	victim := keyFromLabel(t, s, "victim")
	p.runActs(t, 2)

	// The attacker's act three carries the victim's public key.
	attacker := p.initiator
	act := buildActThree(t, p, victim.Public().Bytes())
	require.NoError(t, p.responder.RecvActThree(act))

	act, err := p.responder.GenActFour()
	require.NoError(t, err)

	// The attacker cannot decapsulate a ciphertext made for the victim.
	require.ErrorIs(t, attacker.RecvActFour(act), ErrAuth)

	// Its best guess at the transport key is one derived without the
	// act four secret, and the responder rejects what it writes.
	attacker.step = stepTransport
	attacker.sendCipher, attacker.recvCipher = attacker.split()
	var buf bytes.Buffer
	require.NoError(t, attacker.WriteMessage(&buf, []byte("init")))
	_, err = p.responder.ReadMessage(&buf)
	require.ErrorIs(t, err, ErrAuth)

	_, err = p.responder.RemoteStatic()
	require.ErrorIs(t, err, ErrNotAuthenticated)
}

// TestBadKeyWithValidTag checks that a public key in act one, two or three
// that does not parse is refused even when the tags verify, which only a
// peer that knows the handshake keys can arrange. In act two the key also
// has to match the transport id, so the test gives the initiator the id of
// the garbage key.
func TestBadKeyWithValidTag(t *testing.T) {
	t.Parallel()

	s := dhkemSecp256k1
	garbage := bytes.Repeat([]byte{0xff}, s.PublicKeySize())

	// Act one, built by hand with a garbage ephemeral key. Anyone who
	// knows the transport id can build it.
	p := newPair(t, s, "bad keys")
	i := p.initiator
	nonce := make([]byte, pskNonceSize)
	i.mixPSK(nonce)
	i.mixHash(garbage)
	act := append([]byte{testVersion}, nonce...)
	act = append(act, garbage...)
	act = append(act, i.encryptAndHash(nil)...)
	require.ErrorIs(t, p.responder.RecvActOne(act), kem.ErrPublicKey)

	// Act two, with a garbage static key that matches the transport id
	// the initiator was given, so that only the parse can reject it.
	p.reset(t)
	id := transportIDOf(garbage)
	p.initiator.id, p.responder.id = id, id
	act, err := p.initiator.GenActOne()
	require.NoError(t, err)
	r := p.responder
	require.NoError(t, r.RecvActOne(act))
	ct, ss, err := encapsulate(s, r.rand, r.remoteEphemeral)
	require.NoError(t, err)
	r.mixHash(ct)
	r.mixKey(ss)
	act = append([]byte{testVersion}, ct...)
	act = append(act, r.encryptAndHash(garbage)...)
	act = append(act, r.encryptAndHash(nil)...)
	err = p.initiator.RecvActTwo(act)
	require.ErrorIs(t, err, kem.ErrPublicKey)
	require.False(t, errors.Is(err, ErrTransportID))

	// Act three, with a garbage static key under valid tags.
	p.reset(t)
	p.runActs(t, 2)
	act = buildActThree(t, p, garbage)
	require.ErrorIs(t, p.responder.RecvActThree(act), kem.ErrPublicKey)
}

// invalidPoint is a compressed secp256k1 encoding whose x coordinate is not
// a field element, which DHKEM decapsulation rejects explicitly.
func invalidPoint() []byte {
	return append([]byte{0x02}, bytes.Repeat([]byte{0xff}, 32)...)
}

// TestExplicitRejectionIsAuth checks that a ciphertext the scheme rejects
// explicitly is reported as ErrAuth, the same as a failed tag, at each of
// the three places a ciphertext is decapsulated.
func TestExplicitRejectionIsAuth(t *testing.T) {
	t.Parallel()

	s := dhkemSecp256k1
	bad := invalidPoint()
	_, err := s.Decapsulate(keyFromLabel(t, s, "x"), bad)
	require.ErrorIs(t, err, kem.ErrCiphertext)

	check := func(err error) {
		t.Helper()
		require.ErrorIs(t, err, ErrAuth)
		require.False(t, errors.Is(err, kem.ErrCiphertext))
	}

	// Act two: the ephemeral ciphertext is in the clear.
	p := newPair(t, s, "explicit")
	p.runActs(t, 1)
	act := p.genAct(t, 2)
	copy(act[1:], bad)
	check(p.recvAct(2, act))

	// Act three: the ciphertext is encrypted, so the initiator side is
	// built by hand.
	p.reset(t)
	p.runActs(t, 2)
	i := p.initiator
	act = []byte{testVersion}
	act = append(act, i.encryptAndHash(bad)...)
	i.mixKey(make([]byte, 32))
	act = append(act, i.encryptAndHash(p.initStatic.Public().Bytes())...)
	act = append(act, i.encryptAndHash(nil)...)
	check(p.recvAct(3, act))

	// Act four, likewise from the responder's side.
	p.reset(t)
	p.runActs(t, 3)
	r := p.responder
	act = []byte{testVersion}
	act = append(act, r.encryptAndHash(bad)...)
	r.mixKey(make([]byte, 32))
	act = append(act, r.encryptAndHash(nil)...)
	check(p.recvAct(4, act))
}

// failingReader fails every read with errFail.
type failingReader struct{}

var errFail = errors.New("fail")

// Read implements io.Reader.
func (failingReader) Read([]byte) (int, error) {
	return 0, errFail
}

// TestRandomnessFailure checks that a randomness failure in any act that
// draws randomness is returned and leaves the Machine failed.
func TestRandomnessFailure(t *testing.T) {
	t.Parallel()

	s := mlkem768
	p := newPair(t, s, "randomness")
	id := NewTransportID(p.respStatic.Public())

	// Act one fails at its first draw, the nonce.
	i, err := NewInitiator(p.params, p.initStatic, id, failingReader{})
	require.NoError(t, err)
	_, err = i.GenActOne()
	require.ErrorIs(t, err, errFail)
	require.ErrorContains(t, err, "act one nonce")
	_, err = i.GenActOne()
	require.ErrorIs(t, err, ErrState)

	// Act one fails at its second draw, the ephemeral key seed, and
	// keeps no ephemeral key.
	i, err = NewInitiator(p.params, p.initStatic, id,
		io.MultiReader(bytes.NewReader(make([]byte, pskNonceSize)),
			failingReader{}))
	require.NoError(t, err)
	_, err = i.GenActOne()
	require.ErrorIs(t, err, errFail)
	require.ErrorContains(t, err, "key seed")
	require.Nil(t, i.localEphemeral)
	_, err = i.GenActOne()
	require.ErrorIs(t, err, ErrState)

	// Act two fails when the responder's randomness does.
	p.responder.rand = failingReader{}
	p.runActs(t, 1)
	_, err = p.responder.GenActTwo()
	require.ErrorIs(t, err, errFail)

	// Act three fails when the initiator's does.
	p.reset(t)
	p.runActs(t, 2)
	p.initiator.rand = failingReader{}
	_, err = p.initiator.GenActThree()
	require.ErrorIs(t, err, errFail)
	_, err = p.initiator.GenActThree()
	require.ErrorIs(t, err, ErrState)

	// Act four fails when the responder's does.
	p.reset(t)
	p.runActs(t, 3)
	p.responder.rand = failingReader{}
	_, err = p.responder.GenActFour()
	require.ErrorIs(t, err, errFail)
}

// TestDecapFailureNotSkipped checks that a failed decapsulation ends the
// act, rather than going on with no secret. If a reader went on, the next
// key would be HKDF(ck, empty), and anyone who knew ck could forge the
// tags; after act one ck is public, since it comes from the protocol name,
// the transport id and act one alone. Each forged act here carries a
// ciphertext the scheme rejects explicitly and tags under exactly that
// key.
func TestDecapFailureNotSkipped(t *testing.T) {
	t.Parallel()

	s := dhkemSecp256k1
	bad := invalidPoint()
	p := newPair(t, s, "decap skipped")

	// Act two, forged from the responder's state, which anyone who knows
	// the transport id can reproduce.
	p.runActs(t, 1)
	f := p.responder
	f.mixHash(bad)
	f.mixKey(nil)
	act := append([]byte{testVersion}, bad...)
	act = append(act, f.encryptAndHash(p.respStatic.Public().Bytes())...)
	act = append(act, f.encryptAndHash(nil)...)
	require.ErrorIs(t, p.recvAct(2, act), ErrAuth)

	// Act three, forged from the initiator's state.
	p.reset(t)
	p.runActs(t, 2)
	f = p.initiator
	act = []byte{testVersion}
	act = append(act, f.encryptAndHash(bad)...)
	f.mixKey(nil)
	act = append(act, f.encryptAndHash(p.initStatic.Public().Bytes())...)
	act = append(act, f.encryptAndHash(nil)...)
	require.ErrorIs(t, p.recvAct(3, act), ErrAuth)

	// Act four, forged from the responder's state.
	p.reset(t)
	p.runActs(t, 3)
	f = p.responder
	act = []byte{testVersion}
	act = append(act, f.encryptAndHash(bad)...)
	f.mixKey(nil)
	act = append(act, f.encryptAndHash(nil)...)
	require.ErrorIs(t, p.recvAct(4, act), ErrAuth)
}

// TestStaticTagChecked checks that act two and act three are refused when
// the encrypted static key does not verify, even if the final tag would
// verify on a hash that skipped it. Such a tag needs the handshake key, so
// only the sender itself could build it.
func TestStaticTagChecked(t *testing.T) {
	t.Parallel()

	s := mlkem768
	p := newPair(t, s, "static tags")
	garbage := make([]byte, s.PublicKeySize()+macSize)

	// Act two.
	p.runActs(t, 1)
	f := p.responder
	ct, ss, err := encapsulate(s, f.rand, f.remoteEphemeral)
	require.NoError(t, err)
	f.mixHash(ct)
	f.mixKey(ss)
	f.nonce++
	act := append([]byte{testVersion}, ct...)
	act = append(act, garbage...)
	act = append(act, f.encryptAndHash(nil)...)
	err = p.recvAct(2, act)
	require.ErrorIs(t, err, ErrAuth)
	require.False(t, errors.Is(err, ErrTransportID))

	// Act three.
	p.reset(t)
	p.runActs(t, 2)
	f = p.initiator
	ct, ss, err = encapsulate(s, shake([]byte("enc")), f.remoteStatic)
	require.NoError(t, err)
	act = []byte{testVersion}
	act = append(act, f.encryptAndHash(ct)...)
	f.mixKey(ss)
	f.nonce++
	act = append(act, garbage...)
	act = append(act, f.encryptAndHash(nil)...)
	err = p.recvAct(3, act)
	require.ErrorIs(t, err, ErrAuth)
	require.False(t, errors.Is(err, kem.ErrPublicKey))
}
