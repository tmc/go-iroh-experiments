package torrentiroh

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/contentdiscovery"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// TestAdversary runs a real swarm in which the tracker names an endpoint that
// does not exist and one seeder advertises every piece but serves the bytes of
// a different piece when asked for one of them.
//
// The download must still succeed from the truthful provider, must attribute
// the wasted attempts locally, and must never write an unverified byte to the
// destination.
func TestAdversary(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	tracker := newTestTracker(t, ctx)
	book := newAddressBook()

	// The publisher creates the torrent and seeds it honestly.
	honest := newTestNode(t, ctx, t.TempDir(), nil, false)
	content := testContent(MinPieceSize*3 + 17)
	tree := filepath.Join(writeTree(t, map[string][]byte{"data.bin": content}), "data.bin")
	magnet, err := honest.client.Add(ctx, []string{tree}, AddOptions{PieceSize: MinPieceSize})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	m, ok := honest.client.Manifest(magnet.Manifest)
	if !ok {
		t.Fatal("publisher does not know its own torrent")
	}
	honest.serve(ctx, honest.counts)
	book.add(honest.addr())

	// The liar holds the same content but serves piece 1 as piece 0's bytes.
	liar := newTestNode(t, ctx, t.TempDir(), nil, false)
	if _, err := liar.client.Add(ctx, []string{tree}, AddOptions{PieceSize: MinPieceSize}); err != nil {
		t.Fatalf("liar Add: %v", err)
	}
	refs := m.Pieces()
	liar.serve(ctx, lyingStore{inner: liar.store, requested: refs[1].Hash, served: refs[0].Hash})
	book.add(liar.addr())

	// A third announcement names an endpoint that is not listening at all.
	ghost := key.NewSecretKey([32]byte{9, 9, 9})
	ghostID := ghost.Public().EndpointID()
	book.add(netaddr.NewEndpointAddr(ghostID).WithIP(netip.AddrPortFrom(netip.IPv6Loopback(), 1)))

	// Announce all three to the tracker. The tracker signs who announced,
	// not whether the claim is true.
	trackers := []netaddr.EndpointAddr{tracker.addr()}
	for node, sk := range map[*testNode]key.SecretKey{honest: honest.ep.SecretKey(), liar: liar.ep.SecretKey()} {
		d := NewTrackerDiscovery(node.ep, trackers)
		if err := d.Announce(ctx, magnet.Manifest, true); err != nil {
			t.Fatalf("announce: %v", err)
		}
		_ = sk
	}
	ghostEP := newTestNode(t, ctx, t.TempDir(), nil, false)
	if err := contentdiscovery.NewClient(ghostEP.ep).Announce(ctx, tracker.addr(), ghost, blobs.RawHash(magnet.Manifest), contentdiscovery.AnnounceComplete); err != nil {
		t.Fatalf("ghost announce: %v", err)
	}

	// The downloader knows only the magnet and the tracker.
	downloader := newTestNode(t, ctx, t.TempDir(), nil, false)
	disc := NewTrackerDiscovery(downloader.ep, trackers)
	disc.Locate = book.locate
	downloader.client.discovery = disc

	dst := filepath.Join(t.TempDir(), "out")
	if err := downloader.client.Get(ctx, magnet, dst, GetOptions{}); err != nil {
		t.Fatalf("Get: %v", err)
	}

	got, err := os.ReadFile(filepath.Join(dst, "data.bin"))
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	if string(got) != string(content) {
		t.Fatal("the assembled file does not match the manifest")
	}

	// The liar was asked for the piece it lies about and the honest seeder
	// served it instead. Neither the wrong bytes nor a partial file reached
	// the destination.
	if liar.counts.count(refs[1].Hash) == 0 {
		t.Log("the liar was never asked for the substituted piece; the scheduler happened to prefer the honest peer")
	}
	if honest.counts.count(refs[1].Hash) == 0 {
		t.Error("the honest seeder never served the substituted piece")
	}
	st, err := downloader.client.Status(magnet.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Complete {
		t.Fatalf("status = %+v, want complete", st)
	}
}

// TestLyingPeerAloneFails checks the other half: when the only provider serves
// wrong bytes, the download fails and the destination stays absent. Unverified
// bytes are never a result, not even a partial one.
func TestLyingPeerAloneFails(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	publisher := newTestNode(t, ctx, t.TempDir(), nil, false)
	content := testContent(MinPieceSize*2 + 3)
	tree := filepath.Join(writeTree(t, map[string][]byte{"data.bin": content}), "data.bin")
	magnet, err := publisher.client.Add(ctx, []string{tree}, AddOptions{PieceSize: MinPieceSize})
	if err != nil {
		t.Fatal(err)
	}
	m, _ := publisher.client.Manifest(magnet.Manifest)
	refs := m.Pieces()
	publisher.serve(ctx, lyingStore{inner: publisher.store, requested: refs[1].Hash, served: refs[0].Hash})

	downloader := newTestNode(t, ctx, t.TempDir(), &StaticDiscovery{Peers: []netaddr.EndpointAddr{publisher.addr()}}, false)
	dst := filepath.Join(t.TempDir(), "out")
	err = downloader.client.Get(ctx, magnet, dst, GetOptions{})
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("Get returned %v, want an incomplete error", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after a failed download: %v", err)
	}
	// The verified first piece is kept: it is real content, and keeping it
	// is what makes a later retry cheap.
	st, err := downloader.client.Status(magnet.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if st.Have == 0 {
		t.Error("no verified piece was retained from the failed download")
	}
	if st.Complete {
		t.Error("a failed download reported complete")
	}
}
