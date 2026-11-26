package timeiroh_test

import (
	"crypto/rand"
	"fmt"
	"log"
	"time"

	"github.com/tmc/go-iroh-experiments/timeiroh"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// Example bounds the age of a transparency log checkpoint with witnessed
// time. Two witnesses cosign the checkpoint with their clock readings, and
// the freshness check a log client runs before accepting an update
// compares the second-newest of them against a limit.
func Example() {
	// A log operator signs a checkpoint.
	skey, _, err := note.GenerateKey(rand.Reader, "example.org/log")
	if err != nil {
		log.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		log.Fatal(err)
	}
	checkpoint, err := note.Sign(&note.Note{
		Text: "example.org/log\n5\nOCEZTF0Y6TnKgYbHqmXqBOOG7EULQwZ2bT/cKxYNEMY=\n",
	}, signer)
	if err != nil {
		log.Fatal(err)
	}

	// Two witnesses saw it half an hour ago and cosigned it.
	halfHourAgo := func() time.Time { return time.Now().Add(-30 * time.Minute) }
	var witnesses []key.EndpointID
	cosigned := checkpoint
	for range 2 {
		sk, err := key.GenerateSecretKey()
		if err != nil {
			log.Fatal(err)
		}
		w := timeiroh.NewWitness(sk, halfHourAgo)
		witnesses = append(witnesses, w.ID())
		if cosigned, err = w.Cosign(checkpoint); err != nil {
			log.Fatal(err)
		}
		checkpoint = cosigned
	}

	age, err := timeiroh.Age(cosigned, witnesses, 2)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("age:", age.Round(time.Minute))
	fmt.Println("accepted within an hour:", timeiroh.Fresh(witnesses, 2, time.Hour)(cosigned) == nil)
	fmt.Println("accepted within a minute:", timeiroh.Fresh(witnesses, 2, time.Minute)(cosigned) == nil)
	// Output:
	// age: 30m0s
	// accepted within an hour: true
	// accepted within a minute: false
}

// ExampleTicker_Record orders two events with a Proof of History chain.
// The chain proves the order and the sequential work between them without
// any signature or agreement.
func ExampleTicker_Record() {
	sk, err := key.GenerateSecretKey()
	if err != nil {
		log.Fatal(err)
	}
	ticker := timeiroh.NewTicker(sk, [32]byte{}, 4096)

	first, err := ticker.Record([]byte("first"))
	if err != nil {
		log.Fatal(err)
	}
	second, err := ticker.Record([]byte("second"))
	if err != nil {
		log.Fatal(err)
	}

	fmt.Println("first before second:", first.Index < second.Index)
	fmt.Println("chain verifies:", timeiroh.VerifyChain(ticker.Chain()) == nil)
	// Output:
	// first before second: true
	// chain verifies: true
}
