package sumdbiroh_test

import (
	"fmt"

	"github.com/tmc/go-iroh-experiments/sumdbiroh"
	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

func ExampleNewMirror() {
	store, err := blobs.NewMemStore()
	if err != nil {
		panic(err)
	}
	m, err := sumdbiroh.NewMirror(
		sumdbiroh.DefaultVerifier(),
		store,
		sumdbiroh.WithUpstream(sumdbiroh.HTTPFetcher{Base: sumdbiroh.DefaultUpstream}),
	)
	if err != nil {
		panic(err)
	}
	fmt.Println(m.Origin())
	// Output:
	// go.sum database tree
}

func ExampleTilePath() {
	t := tlog.Tile{H: sumdbiroh.TileHeight, L: 0, N: 1234, W: 256}
	fmt.Println(sumdbiroh.TilePath(t))
	// Output:
	// tile/8/0/x001/234
}
