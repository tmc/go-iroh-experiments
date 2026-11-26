package sigstoreiroh

import (
	"context"
	"os"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/tlog"
)

// TestLive reads the real Rekor log: it fetches the current checkpoint,
// verifies the log signature and every witness cosignature against the
// embedded keys, checks that the newest cosignature is recent, and verifies
// level-0 tile 0 against the checkpoint through tlog.TileHashReader, which
// pulls the whole parent chain up to the root hash.
//
// It runs only with SIGSTOREIROH_LIVE=1, so the default test run needs no
// network.
func TestLive(t *testing.T) {
	if os.Getenv("SIGSTOREIROH_LIVE") != "1" {
		t.Skip("set SIGSTOREIROH_LIVE=1 to read the live log")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	log, err := RekorLog()
	if err != nil {
		t.Fatal(err)
	}
	witnesses, err := RekorWitnesses()
	if err != nil {
		t.Fatal(err)
	}
	// One cosignature, no older than a day: the log is cosigned every few
	// seconds, so a day is a generous bound on witness liveness.
	policy, err := NewPolicy(log, witnesses, 1, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	f := HTTPFetcher{Base: log.Base}
	msg, err := f.Fetch(ctx, "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	cp, cosigs, err := policy.Open(msg)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s size %d root %v", cp.Origin, cp.Tree.N, cp.Tree.Hash)
	for _, c := range cosigs {
		t.Logf("cosigned by %s at %v (%v ago)", c.Name, c.Time, time.Since(c.Time).Round(time.Second))
	}
	if len(cosigs) == 0 {
		t.Fatal("the live checkpoint carries no verifiable cosignature")
	}

	// Verifying one leaf hash of tile 0 forces TileHashReader to fetch and
	// authenticate tile 0 and every parent tile up to the tree hash.
	reader := tlog.TileHashReader(cp.Tree, httpTiles{ctx: ctx, fetch: f})
	hashes, err := reader.ReadHashes([]int64{tlog.StoredHashIndex(0, 0)})
	if err != nil {
		t.Fatalf("verify tile 0 against the checkpoint: %v", err)
	}
	tile, err := f.Fetch(ctx, TilePath(tlog.Tile{H: TileHeight, L: 0, N: 0, W: tileWidth}))
	if err != nil {
		t.Fatal(err)
	}
	stored, err := tileHashes(tile)
	if err != nil {
		t.Fatal(err)
	}
	if hashes[0] != stored[0] {
		t.Fatalf("authenticated leaf 0 is %v, tile 0 holds %v", hashes[0], stored[0])
	}
	t.Logf("leaf 0 = %v, verified against the checkpoint root", hashes[0])
}
