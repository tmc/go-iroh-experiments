package agreementiroh_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/tmc/go-iroh-experiments/agreementiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
)

// Example runs three nodes over an in-process bus for two rounds and shows
// that they agree on every block. Real deployments give each node an iroh
// endpoint and [agreementiroh.GossipTransport]; the protocol is the same.
func Example() {
	keys := make([]key.SecretKey, 3)
	stake := make(agreementiroh.Stake, len(keys))
	for i := range keys {
		var seed [32]byte
		seed[0] = byte(i + 1)
		copy(seed[1:], "agreementiroh example")
		keys[i] = key.NewSecretKey(seed)
		stake[keys[i].Public().EndpointID()] = 100
	}
	genesis := agreementiroh.Genesis{Name: "example.org/log", Stake: stake}

	// A committee as large as the whole stake makes every node a member of
	// every step, so the example runs the same way every time.
	params := agreementiroh.DefaultParams()
	params.TauStep, params.TauFinal = genesis.Total(), genesis.Total()
	params.LambdaProposal = 200 * time.Millisecond
	params.LambdaBlock = 200 * time.Millisecond
	params.LambdaStep = 200 * time.Millisecond

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	bus := agreementiroh.NewMemoryBus(len(keys))
	nodes := make([]*agreementiroh.Node, len(keys))
	for i := range keys {
		store, err := blobs.NewMemStore()
		if err != nil {
			log.Fatal(err)
		}
		if nodes[i], err = agreementiroh.NewNode(keys[i], bus.Transport(i), store, genesis, params); err != nil {
			log.Fatal(err)
		}
		go nodes[i].Run(ctx)
	}

	for round := 1; round <= 2; round++ {
		var hashes []string
		for _, node := range nodes {
			for {
				chain := node.Chain()
				if len(chain) >= round {
					hashes = append(hashes, fmt.Sprintf("%x", chain[round-1].Hash()))
					break
				}
				select {
				case <-ctx.Done():
					log.Fatal("timed out")
				case <-time.After(10 * time.Millisecond):
				}
			}
		}
		agreed := true
		for _, h := range hashes {
			agreed = agreed && h == hashes[0]
		}
		fmt.Printf("round %d agreed by %d nodes: %v\n", round, len(hashes), agreed)
	}
	// Output:
	// round 1 agreed by 3 nodes: true
	// round 2 agreed by 3 nodes: true
}
