package pqnoise

import (
	"testing"
)

// FuzzRecvActOne feeds arbitrary bytes to a responder's act one reader. It
// must not panic, and it must never accept: a valid act one needs a tag
// under a key derived from the responder's transport id, which the fuzzer
// does not know.
// The seed corpus holds an honest act and corruptions of it.
func FuzzRecvActOne(f *testing.F) {
	p := newPair(f, secp256k1MLKEM768, "fuzz act one")
	honest := p.genAct(f, 1)

	f.Add(honest)
	f.Add(honest[:len(honest)-1])
	f.Add([]byte{})
	f.Add(append([]byte{testVersion}, make([]byte, len(honest)-1)...))

	f.Fuzz(func(t *testing.T, act []byte) {
		resp, err := NewResponder(p.params, p.respStatic,
			shake([]byte("fuzz")))
		if err != nil {
			t.Fatal(err)
		}

		err = resp.RecvActOne(act)
		if err == nil && string(act) != string(honest) {
			t.Fatalf("accepted a forged act one")
		}
	})
}

// FuzzRecvActFour feeds arbitrary bytes to an initiator's act four reader
// after three honest acts. It must not panic and must reject anything but
// the honest act.
func FuzzRecvActFour(f *testing.F) {
	p := newPair(f, mlkem768, "fuzz act four")
	p.runActs(f, 3)
	honest := p.genAct(f, 4)

	f.Add(honest)
	f.Add(honest[:1])
	f.Add([]byte{})
	f.Add(append([]byte{testVersion}, make([]byte, len(honest)-1)...))

	f.Fuzz(func(t *testing.T, act []byte) {
		p.reset(t)
		p.runActs(t, 3)

		err := p.initiator.RecvActFour(act)
		if err == nil && string(act) != string(honest) {
			t.Fatalf("accepted a forged act four")
		}
	})
}
