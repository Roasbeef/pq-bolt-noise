// Command actsize prints the handshake act sizes for every implemented KEM
// as a GitHub-flavored markdown table. The numbers come from the same
// Params methods the handshake uses, so the tables in the documents can be
// checked by running it again.
package main

import (
	"fmt"
	"strings"

	pqnoise "github.com/roasbeef/pq-bolt-noise"
	"github.com/roasbeef/pq-bolt-noise/hybrid"
	"github.com/roasbeef/pq-sphinx/kem"
)

// bolt8Total is the size of the three BOLT 8 acts: 50, 50 and 66 bytes.
const bolt8Total = 50 + 50 + 66

// comma formats n with thousands separators.
func comma(n int) string {
	s := fmt.Sprint(n)
	var b strings.Builder
	for i, c := range s {
		if i > 0 && (len(s)-i)%3 == 0 {
			b.WriteByte(',')
		}
		b.WriteRune(c)
	}

	return b.String()
}

func main() {
	fmt.Println("| Scheme | P | C | Act 1 | Act 2 | Act 3 | Act 4 | " +
		"Total |")
	fmt.Println("|---|---:|---:|---:|---:|---:|---:|---:|")
	fmt.Printf("| BOLT 8 (secp256k1 XK) | 33 | - | 50 | 50 | 66 | - "+
		"| %d |\n", bolt8Total)

	kems := make([]pqnoise.KEM, 0)
	for _, s := range kem.All() {
		kems = append(kems, pqnoise.FromScheme(s))
	}
	for _, h := range hybrid.All() {
		kems = append(kems, h)
	}

	for _, s := range kems {
		// The version byte does not change any size.
		p, err := pqnoise.NewParams(0, s)
		if err != nil {
			panic(err)
		}

		fmt.Printf("| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			s.Name(), comma(s.PublicKeySize()),
			comma(s.CiphertextSize()), comma(p.ActOneSize()),
			comma(p.ActTwoSize()), comma(p.ActThreeSize()),
			comma(p.ActFourSize()), comma(p.HandshakeSize()))
	}
}
