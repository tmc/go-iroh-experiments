package sigstoreiroh_test

import (
	"fmt"
	"log"
	"os"

	"github.com/tmc/go-iroh-experiments/sigstoreiroh"
)

// Example verifies a real Rekor checkpoint against the embedded log and
// witness keys: the log signature proves what the tree is, and the
// timestamped witness cosignatures prove when it was last seen.
func Example() {
	msg, err := os.ReadFile("testdata/rekor-checkpoint.txt")
	if err != nil {
		log.Fatal(err)
	}
	rekor, err := sigstoreiroh.RekorLog()
	if err != nil {
		log.Fatal(err)
	}
	witnesses, err := sigstoreiroh.RekorWitnesses()
	if err != nil {
		log.Fatal(err)
	}
	// Two of the known witnesses must have cosigned; a maximum age of zero
	// accepts any timestamp, which is what verifying a stored checkpoint
	// calls for. A gateway serving live reads passes a real window.
	policy, err := sigstoreiroh.NewPolicy(rekor, witnesses, 2, 0)
	if err != nil {
		log.Fatal(err)
	}
	checkpoint, cosignatures, err := policy.Open(msg)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Println("origin:", checkpoint.Origin)
	fmt.Println("size:", checkpoint.Tree.N)
	for _, c := range cosignatures {
		fmt.Println("cosigned by:", c.Name)
	}
	// Output:
	// origin: log2025-1.rekor.sigstore.dev
	// size: 91899905
	// cosigned by: witness.stagemole.eu
	// cosigned by: staging.witness.transparency.goog/ring-any-bells
	// cosigned by: witness.navigli.sunlight.geomys.org
}

// ExampleTilePath shows the tlog-tiles path forms, including the "x" form
// for indexes above 999 and the partial-tile suffix.
func ExampleTilePath() {
	for _, path := range []string{
		"tile/0/000",
		"tile/1/x001/x234/067",
		"tile/entries/012.p/17",
	} {
		tile, err := sigstoreiroh.ParseTilePath(path)
		if err != nil {
			log.Fatal(err)
		}
		fmt.Printf("level %d tile %d width %d -> %s\n", tile.L, tile.N, tile.W, sigstoreiroh.TilePath(tile))
	}
	// Output:
	// level 0 tile 0 width 256 -> tile/0/000
	// level 1 tile 1234067 width 256 -> tile/1/x001/x234/067
	// level -1 tile 12 width 17 -> tile/entries/012.p/17
}
