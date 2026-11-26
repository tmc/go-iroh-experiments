package torrentiroh

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tmc/go-iroh/netaddr"
)

// TestResumeAndProgressiveSeeding interrupts a download partway, proves with
// the seeder's own request counters that a restart does not re-fetch what is
// already verified, and proves that the still-partial downloader can serve a
// piece to a fourth peer before it has finished.
func TestResumeAndProgressiveSeeding(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// The publisher holds the whole torrent and serves slowly enough that
	// the download can be interrupted at a known point.
	publisher := newTestNode(t, ctx, t.TempDir(), nil, false)
	content := testContent(MinPieceSize*8 + 5)
	tree := filepath.Join(writeTree(t, map[string][]byte{"data.bin": content}), "data.bin")
	magnet, err := publisher.client.Add(ctx, []string{tree}, AddOptions{PieceSize: MinPieceSize})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	m, _ := publisher.client.Manifest(magnet.Manifest)
	refs := m.Pieces()
	publisher.counts.setDelay(60 * time.Millisecond)
	publisher.serve(ctx, publisher.counts)

	// The downloader keeps its store across the restart.
	storeDir := t.TempDir()
	disc := &StaticDiscovery{Peers: []netaddr.EndpointAddr{publisher.addr()}}
	policy := testPolicy()
	policy.MaxConcurrentRequests = 1
	policy.MaxRequestsPerPeer = 1

	downloader := newTestNodeWithPolicy(t, ctx, storeDir, disc, policy)

	// Interrupt once a few pieces are verified.
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 1)
	go func() {
		done <- downloader.client.Get(runCtx, magnet, filepath.Join(t.TempDir(), "first"), GetOptions{})
	}()
	deadline := time.Now().Add(60 * time.Second)
	var partial Status
	for time.Now().Before(deadline) {
		st, err := downloader.client.Status(magnet.Manifest)
		if err != nil {
			t.Fatal(err)
		}
		if st.Have >= 2 {
			partial = st
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if partial.Have < 2 {
		t.Fatalf("download did not reach two pieces: %+v", partial)
	}
	stop()
	<-done
	if partial.Complete {
		t.Fatal("the download finished before it could be interrupted")
	}

	// The interrupted downloader serves what it has. A fourth peer fetches
	// one of those pieces from it, which is progressive seeding: a peer that
	// has no complete file is still useful to the swarm.
	downloader.serve(ctx, downloader.counts)
	held := heldPieces(t, downloader.client, magnet.Manifest)
	if len(held) == 0 {
		t.Fatal("the interrupted downloader holds no pieces")
	}
	fourth := newTestNode(t, ctx, t.TempDir(), &StaticDiscovery{Peers: []netaddr.EndpointAddr{downloader.addr()}}, false)
	f := newDialFetcher(EndpointDialer(fourth.ep))
	defer f.close()
	resp, err := f.have(ctx, downloader.addr(), magnet.Manifest, len(refs))
	if err != nil {
		t.Fatalf("availability query against a partial peer: %v", err)
	}
	if resp.Bits.Count() != partial.Have {
		t.Errorf("partial peer advertises %d pieces, holds %d", resp.Bits.Count(), partial.Have)
	}
	if resp.Bits.Complete(len(refs)) {
		t.Error("a partial peer advertised a complete bitfield")
	}
	want := refs[held[0]]
	got, err := f.blob(ctx, downloader.addr(), want.Hash, want.Length)
	if err != nil {
		t.Fatalf("fetch a piece from a partial peer: %v", err)
	}
	if uint64(len(got)) != want.Length {
		t.Fatalf("piece from a partial peer is %d bytes, want %d", len(got), want.Length)
	}

	// Restart over the same store and finish. The seeder must not be asked
	// again for any piece the downloader already verified.
	publisher.counts.reset()
	publisher.counts.setDelay(0)
	restarted, err := NewClient(downloader.store, disc, EndpointDialer(downloader.ep), policy)
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	st, err := restarted.Status(magnet.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if st.Have != partial.Have {
		t.Fatalf("restart found %d pieces, the interrupted run had %d", st.Have, partial.Have)
	}
	dst := filepath.Join(t.TempDir(), "out")
	if err := restarted.Get(ctx, magnet, dst, GetOptions{}); err != nil {
		t.Fatalf("resumed Get: %v", err)
	}
	for _, i := range held {
		if n := publisher.counts.count(refs[i].Hash); n != 0 {
			t.Errorf("piece %d was fetched %d times after it was already verified", i, n)
		}
	}
	body, err := os.ReadFile(filepath.Join(dst, "data.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != string(content) {
		t.Fatal("the resumed download assembled the wrong content")
	}
}

// heldPieces returns the indexes of the pieces a client currently holds.
func heldPieces(t *testing.T, c *Client, manifest [32]byte) []int {
	t.Helper()
	bits, pieces, _, ok, err := c.Have(context.Background(), manifest)
	if err != nil || !ok {
		t.Fatalf("Have: ok=%v err=%v", ok, err)
	}
	var out []int
	for i := range pieces {
		if bits.Has(i) {
			out = append(out, i)
		}
	}
	return out
}

// newTestNodeWithPolicy is newTestNode with an explicit policy.
func newTestNodeWithPolicy(t *testing.T, ctx context.Context, dir string, discovery Discovery, policy Policy) *testNode {
	t.Helper()
	n := newTestNode(t, ctx, dir, discovery, false)
	c, err := NewClient(n.store, discovery, EndpointDialer(n.ep), policy)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	n.client = c
	return n
}
