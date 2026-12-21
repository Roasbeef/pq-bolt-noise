package pqnoise

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/roasbeef/pq-sphinx/kem"
)

// lightningPrologue is the Noise prologue, kept from BOLT 8.
var lightningPrologue = []byte("lightning")

var (
	// ErrState is returned when a method is called out of order, twice,
	// by the wrong role, or after an earlier failure.
	ErrState = errors.New("pqnoise: call out of order")

	// ErrActSize is returned when an act has the wrong length.
	ErrActSize = errors.New("pqnoise: wrong act length")

	// ErrVersion is returned when an act starts with a version byte other
	// than the one in Params.
	ErrVersion = errors.New("pqnoise: unknown handshake version")

	// ErrAuth is returned when a tag fails to verify, or when a
	// decapsulation fails on a ciphertext the scheme rejects explicitly.
	// The two are one error on purpose: a reader must not reveal which
	// of them happened.
	ErrAuth = errors.New("pqnoise: authentication failed")

	// ErrNotAuthenticated is returned by RemoteStatic before the peer has
	// proven that it holds its static key.
	ErrNotAuthenticated = errors.New("pqnoise: peer not yet " +
		"authenticated")

	// ErrKeys is returned by NewMachine when the keys do not fit the role
	// or the scheme.
	ErrKeys = errors.New("pqnoise: invalid keys for this role")
)

// step is the next act a Machine expects, or the transport phase.
type step uint8

const (
	// stepActOne expects GenActOne from an initiator and RecvActOne from
	// a responder.
	stepActOne step = iota

	// stepActTwo expects RecvActTwo or GenActTwo.
	stepActTwo

	// stepActThree expects GenActThree or RecvActThree.
	stepActThree

	// stepActFour expects RecvActFour or GenActFour.
	stepActFour

	// stepTransport allows transport messages to be written and read.
	stepTransport

	// stepFailed is terminal: an act or a message failed, and the
	// connection must be closed.
	stepFailed
)

// stepNames names the steps for error messages.
var stepNames = [...]string{
	"act one", "act two", "act three", "act four", "transport", "failed",
}

// Machine is the handshake and transport state machine for one end of a
// connection, in the shape of lnd's brontide.Machine. The acts run in this
// order, initiator on the left:
//
//	GenActOne()   ->
//	                  RecvActOne()
//	              <-  GenActTwo()
//	RecvActTwo()
//	GenActThree() ->
//	                  RecvActThree()
//	              <-  GenActFour()
//	RecvActFour()
//
// which is the X1Kmlkem pattern of the Noise ML-KEM draft
//
//	<- s
//	...
//	-> e, skem
//	<- ekem
//	-> s
//	<- skem
//
// The initiator knows the responder is who it expects once RecvActTwo
// succeeds. The responder knows who the initiator is only once it has read
// a transport message, the first data that only the holder of the
// initiator's static key could have encrypted; RemoteStatic enforces this.
//
// Every method checks that it is called by the right role at the right
// step, and any failure leaves the Machine in a terminal state in which
// every act and message method returns ErrState. A Machine is not safe for concurrent use.
type Machine struct {
	symmetricState

	// params fixes the version byte and the KEM.
	params *Params

	// initiator is true for the end that sends act one.
	initiator bool

	// rand supplies every seed: encapsulations and the ephemeral key.
	rand io.Reader

	// localStatic is this end's static KEM key.
	localStatic kem.PrivateKey

	// localEphemeral is the initiator's ephemeral key, held from act one
	// to act two.
	localEphemeral kem.PrivateKey

	// remoteStatic is the peer's static public key: known in advance by
	// the initiator, learned in act three by the responder.
	remoteStatic kem.PublicKey

	// remoteEphemeral is the initiator's ephemeral public key, held by
	// the responder from act one to act two.
	remoteEphemeral kem.PublicKey

	// step is the next thing the Machine expects.
	step step

	// peerAuthenticated is set once the peer has proven it holds its
	// static key.
	peerAuthenticated bool

	// sendCipher and recvCipher are the transport keys after the split.
	sendCipher cipherState
	recvCipher cipherState

	// bodyLen is the ciphertext length announced by the last header
	// read, or zero when no header is pending.
	bodyLen int
}

// NewMachine returns a Machine for one end of a connection.
//
// localStatic is this end's static key. An initiator passes the responder's
// static public key as remoteStatic; a responder passes nil, since it learns
// the initiator's key in act three. rand supplies every seed the handshake
// draws; nil means crypto/rand. Tests pass a deterministic reader to
// reproduce the vectors.
func NewMachine(params *Params, initiator bool, localStatic kem.PrivateKey,
	remoteStatic kem.PublicKey, rand io.Reader) (*Machine, error) {

	if params == nil {
		return nil, ErrNilScheme
	}
	if localStatic == nil || initiator == (remoteStatic == nil) {
		return nil, ErrKeys
	}

	// Parse both public keys under the scheme, so that a key from another
	// scheme is refused here and not in the middle of an act.
	scheme := params.scheme
	localPub, err := scheme.ParsePublicKey(localStatic.Public().Bytes())
	if err != nil {
		return nil, fmt.Errorf("%w: local static: %w", ErrKeys, err)
	}

	responderStatic := localPub
	if initiator {
		responderStatic, err = scheme.ParsePublicKey(
			remoteStatic.Bytes(),
		)
		if err != nil {
			return nil, fmt.Errorf("%w: remote static: %w",
				ErrKeys, err)
		}
	}

	m := &Machine{
		params:      params,
		initiator:   initiator,
		rand:        rand,
		localStatic: localStatic,
	}
	if initiator {
		m.remoteStatic = responderStatic
	}
	if m.rand == nil {
		m.rand = cryptoRand
	}

	// The chaining key and hash start from the protocol name, then absorb
	// the prologue and the responder's static key, which the initiator
	// knows in advance. A mismatch in any of the three fails act one.
	m.initializeSymmetric(params.protocolName)
	m.mixHash(lightningPrologue)
	m.mixHash(responderStatic.Bytes())

	return m, nil
}

// cryptoRand is the default randomness source.
var cryptoRand io.Reader = rand.Reader

// expect checks that the Machine is in step s and that the caller has the
// role the step needs.
func (m *Machine) expect(initiator bool, s step) error {
	if m.step != s || m.initiator != initiator {
		role := "responder"
		if m.initiator {
			role = "initiator"
		}

		return fmt.Errorf("%w: %s is at step %s, not %s", ErrState,
			role, stepNames[m.step], stepNames[s])
	}

	return nil
}

// finish moves to step next if err is nil and to the failed state if not.
func (m *Machine) finish(err error, next step) {
	if err != nil {
		m.step = stepFailed
		return
	}
	m.step = next
}

// checkAct checks an act's length and version byte.
func (m *Machine) checkAct(act []byte, size int, name string) error {
	if len(act) != size {
		return fmt.Errorf("%s: %w: %d bytes, want %d", name,
			ErrActSize, len(act), size)
	}
	if act[0] != m.params.version {
		return fmt.Errorf("%s: %w: %d, want %d", name, ErrVersion,
			act[0], m.params.version)
	}

	return nil
}

// decapsulate recovers a shared secret. A failure the scheme attributes to
// the ciphertext is reported as ErrAuth, the same error as a failed tag, so
// that explicit and implicit rejection look alike. Any other error is a
// local fault and is returned as it is.
func (m *Machine) decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	ss, err := m.params.scheme.Decapsulate(sk, ct)
	switch {
	case errors.Is(err, kem.ErrCiphertext):
		return nil, ErrAuth

	case err != nil:
		return nil, err
	}

	return ss[:], nil
}

// GenActOne builds act one: a fresh ephemeral public key, then a ciphertext
// to the responder's static key, and a tag over both under the key that the
// ciphertext's secret gives.
//
//	-> e, skem
func (m *Machine) GenActOne() ([]byte, error) {
	if err := m.expect(true, stepActOne); err != nil {
		return nil, err
	}

	act, err := m.genActOne()
	m.finish(err, stepActTwo)

	return act, err
}

// genActOne does the work of GenActOne.
func (m *Machine) genActOne() ([]byte, error) {
	scheme := m.params.scheme

	// e
	ephemeralKey, err := kem.GenerateKey(scheme, m.rand)
	if err != nil {
		return nil, fmt.Errorf("act one: %w", err)
	}
	ephemeral := ephemeralKey.Public().Bytes()
	m.mixHash(ephemeral)

	// skem
	ct, ss, err := kem.Encapsulate(scheme, m.rand, m.remoteStatic)
	if err != nil {
		return nil, fmt.Errorf("act one: %w", err)
	}
	m.mixHash(ct)
	m.mixKey(ss[:])
	m.localEphemeral = ephemeralKey

	tag := m.encryptAndHash(nil)

	act := make([]byte, 0, m.params.ActOneSize())
	act = append(act, m.params.version)
	act = append(act, ephemeral...)
	act = append(act, ct...)
	act = append(act, tag...)

	return act, nil
}

// RecvActOne processes act one. Success shows that the initiator knew this
// responder's static public key, and nothing about who the initiator is.
func (m *Machine) RecvActOne(act []byte) error {
	if err := m.expect(false, stepActOne); err != nil {
		return err
	}

	err := m.recvActOne(act)
	m.finish(err, stepActTwo)

	return err
}

// recvActOne does the work of RecvActOne.
func (m *Machine) recvActOne(act []byte) error {
	if err := m.checkAct(act, m.params.ActOneSize(), "act one"); err != nil {
		return err
	}

	c := m.params.scheme.CiphertextSize()
	p := m.params.scheme.PublicKeySize()
	ephemeral := act[1 : 1+p]
	ct := act[1+p : 1+p+c]
	tag := act[1+p+c:]

	// e. The key is absorbed as received and parsed only after the tag
	// verifies, so that every change to it fails as a tag failure.
	m.mixHash(ephemeral)

	// skem
	m.mixHash(ct)
	ss, err := m.decapsulate(m.localStatic, ct)
	if err != nil {
		return fmt.Errorf("act one: %w", err)
	}
	m.mixKey(ss)

	if _, err := m.decryptAndHash(tag); err != nil {
		return fmt.Errorf("act one: %w", ErrAuth)
	}

	m.remoteEphemeral, err = m.params.scheme.ParsePublicKey(ephemeral)
	if err != nil {
		return fmt.Errorf("act one: ephemeral key: %w", err)
	}

	return nil
}

// GenActTwo builds act two: a ciphertext to the initiator's ephemeral key
// and a tag under the key it yields.
//
//	<- ekem
func (m *Machine) GenActTwo() ([]byte, error) {
	if err := m.expect(false, stepActTwo); err != nil {
		return nil, err
	}

	act, err := m.genActTwo()
	m.finish(err, stepActThree)

	return act, err
}

// genActTwo does the work of GenActTwo.
func (m *Machine) genActTwo() ([]byte, error) {
	// ekem
	ct, ss, err := kem.Encapsulate(
		m.params.scheme, m.rand, m.remoteEphemeral,
	)
	if err != nil {
		return nil, fmt.Errorf("act two: %w", err)
	}
	m.mixHash(ct)
	m.mixKey(ss[:])
	m.remoteEphemeral = nil

	tag := m.encryptAndHash(nil)

	act := make([]byte, 0, m.params.ActTwoSize())
	act = append(act, m.params.version)
	act = append(act, ct...)
	act = append(act, tag...)

	return act, nil
}

// RecvActTwo processes act two. Success authenticates the responder: the
// tag is under a key that includes the secret encapsulated to the
// responder's static key in act one.
func (m *Machine) RecvActTwo(act []byte) error {
	if err := m.expect(true, stepActTwo); err != nil {
		return err
	}

	err := m.recvActTwo(act)
	m.finish(err, stepActThree)

	return err
}

// recvActTwo does the work of RecvActTwo.
func (m *Machine) recvActTwo(act []byte) error {
	if err := m.checkAct(act, m.params.ActTwoSize(), "act two"); err != nil {
		return err
	}

	c := m.params.scheme.CiphertextSize()
	ct := act[1 : 1+c]
	tag := act[1+c:]

	// ekem
	m.mixHash(ct)
	ss, err := m.decapsulate(m.localEphemeral, ct)
	if err != nil {
		return fmt.Errorf("act two: %w", err)
	}
	m.mixKey(ss)

	if _, err := m.decryptAndHash(tag); err != nil {
		return fmt.Errorf("act two: %w", ErrAuth)
	}

	// The ephemeral key has done its one job.
	m.localEphemeral = nil
	m.peerAuthenticated = true

	return nil
}

// GenActThree builds act three: the initiator's static public key,
// encrypted, and a tag.
//
//	-> s
func (m *Machine) GenActThree() ([]byte, error) {
	if err := m.expect(true, stepActThree); err != nil {
		return nil, err
	}

	act := make([]byte, 0, m.params.ActThreeSize())
	act = append(act, m.params.version)
	act = append(act, m.encryptAndHash(m.localStatic.Public().Bytes())...)
	act = append(act, m.encryptAndHash(nil)...)
	m.finish(nil, stepActFour)

	return act, nil
}

// RecvActThree processes act three and learns the initiator's claimed
// static key. The claim is not yet proven: the responder must not treat it
// as the initiator's identity until it has read a transport message.
func (m *Machine) RecvActThree(act []byte) error {
	if err := m.expect(false, stepActThree); err != nil {
		return err
	}

	err := m.recvActThree(act)
	m.finish(err, stepActFour)

	return err
}

// recvActThree does the work of RecvActThree.
func (m *Machine) recvActThree(act []byte) error {
	size := m.params.ActThreeSize()
	if err := m.checkAct(act, size, "act three"); err != nil {
		return err
	}

	split := 1 + m.params.scheme.PublicKeySize() + macSize
	static, err := m.decryptAndHash(act[1:split])
	if err != nil {
		return fmt.Errorf("act three: %w", ErrAuth)
	}
	if _, err := m.decryptAndHash(act[split:]); err != nil {
		return fmt.Errorf("act three: %w", ErrAuth)
	}

	m.remoteStatic, err = m.params.scheme.ParsePublicKey(static)
	if err != nil {
		return fmt.Errorf("act three: static key: %w", err)
	}

	return nil
}

// GenActFour builds act four: a ciphertext to the initiator's static key,
// encrypted, then a tag under the key that includes its secret. The
// transport keys are split once it is built, so the responder may send its
// first message in the same flight.
//
//	<- skem
func (m *Machine) GenActFour() ([]byte, error) {
	if err := m.expect(false, stepActFour); err != nil {
		return nil, err
	}

	act, err := m.genActFour()
	m.finish(err, stepTransport)

	return act, err
}

// genActFour does the work of GenActFour.
func (m *Machine) genActFour() ([]byte, error) {
	// skem
	ct, ss, err := kem.Encapsulate(
		m.params.scheme, m.rand, m.remoteStatic,
	)
	if err != nil {
		return nil, fmt.Errorf("act four: %w", err)
	}

	act := make([]byte, 0, m.params.ActFourSize())
	act = append(act, m.params.version)
	act = append(act, m.encryptAndHash(ct)...)
	m.mixKey(ss[:])
	act = append(act, m.encryptAndHash(nil)...)

	m.recvCipher, m.sendCipher = m.split()

	return act, nil
}

// RecvActFour processes act four and splits the transport keys.
func (m *Machine) RecvActFour(act []byte) error {
	if err := m.expect(true, stepActFour); err != nil {
		return err
	}

	err := m.recvActFour(act)
	m.finish(err, stepTransport)

	return err
}

// recvActFour does the work of RecvActFour.
func (m *Machine) recvActFour(act []byte) error {
	if err := m.checkAct(act, m.params.ActFourSize(), "act four"); err != nil {
		return err
	}

	split := 1 + m.params.scheme.CiphertextSize() + macSize
	ct, err := m.decryptAndHash(act[1:split])
	if err != nil {
		return fmt.Errorf("act four: %w", ErrAuth)
	}

	// skem
	ss, err := m.decapsulate(m.localStatic, ct)
	if err != nil {
		return fmt.Errorf("act four: %w", err)
	}
	m.mixKey(ss)

	if _, err := m.decryptAndHash(act[split:]); err != nil {
		return fmt.Errorf("act four: %w", ErrAuth)
	}

	m.sendCipher, m.recvCipher = m.split()

	return nil
}

// RemoteStatic returns the peer's static public key once the peer has
// proven that it holds the private half. For an initiator that is after
// RecvActTwo. For a responder it is after the first transport message has
// been read: act three only carries the initiator's claim.
func (m *Machine) RemoteStatic() (kem.PublicKey, error) {
	if !m.peerAuthenticated {
		return nil, ErrNotAuthenticated
	}

	return m.remoteStatic, nil
}
