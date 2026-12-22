package pqnoise_test

import (
	"bytes"
	"crypto/rand"
	"fmt"

	pqnoise "github.com/roasbeef/pq-bolt-noise"
	"github.com/roasbeef/pq-sphinx/kem"
)

// Example runs the four acts and one message each way. The README's usage
// snippet is this function with the error checks folded away.
func Example() {
	params, _ := pqnoise.NewParams(1, pqnoise.FromScheme(kem.MLKEM768))

	// Each node has a static KEM key. The initiator knows only the
	// responder's transport id, the 32-byte hash a URI carries.
	initKey, _ := kem.GenerateKey(kem.MLKEM768, rand.Reader)
	respKey, _ := kem.GenerateKey(kem.MLKEM768, rand.Reader)
	id := pqnoise.NewTransportID(respKey.Public())

	initiator, _ := pqnoise.NewInitiator(params, initKey, id, rand.Reader)
	responder, _ := pqnoise.NewResponder(params, respKey, rand.Reader)

	act1, _ := initiator.GenActOne()
	_ = responder.RecvActOne(act1) // The initiator knew the id.
	act2, _ := responder.GenActTwo()
	_ = initiator.RecvActTwo(act2) // The key matches the id.
	act3, _ := initiator.GenActThree()
	_ = responder.RecvActThree(act3)
	act4, _ := responder.GenActFour()
	err := initiator.RecvActFour(act4) // The responder is authenticated.
	fmt.Println("handshake:", err)

	// The responder may send its first message in the flight of act
	// four.
	var conn bytes.Buffer
	_ = responder.WriteMessage(&conn, []byte("init from responder"))
	msg, _ := initiator.ReadMessage(&conn)
	fmt.Println(string(msg))

	// The responder trusts the initiator's static key only after it has
	// read a message from it.
	_, err = responder.RemoteStatic()
	fmt.Println("before:", err)

	_ = initiator.WriteMessage(&conn, []byte("init from initiator"))
	msg, _ = responder.ReadMessage(&conn)
	fmt.Println(string(msg))

	peer, _ := responder.RemoteStatic()
	fmt.Println("after:", bytes.Equal(peer.Bytes(), initKey.Public().Bytes()))

	// Output:
	// handshake: <nil>
	// init from responder
	// before: pqnoise: peer not yet authenticated
	// init from initiator
	// after: true
}
