package sumdbiroh

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

// TestP2POfflineVerificationFromPeer proves the core sumdbiroh loop end-to-end:
//  1. Peer A ingests and verifies a 300-record signed sumdb tree from origin.
//  2. The origin HTTP server is shut down completely.
//  3. Peer A announces its signed checkpoint and derived manifest over iroh gossip.
//  4. Peer B (configured with zero upstream!) receives the announcement and
//     fetches all hash and data tiles purely from Peer A over iroh blobs,
//     deriving the identical manifest root.
//  5. An unmodified golang.org/x/mod/sumdb.Client verifies lookups and Merkle
//     inclusion proofs against Peer B's local HTTP gateway with origin offline.
func TestP2POfflineVerificationFromPeer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()

	origin := newTestOrigin(t, "sum.p2p.example")
	origin.addModules(t, "p2p", 0, 300) // 1 full tile (256) + 1 partial tile (44) + level-1

	// Peer A: ingests from origin over HTTP.
	storeA, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	mirrorA, err := NewMirror(origin.verifier, storeA)
	if err != nil {
		t.Fatal(err)
	}
	statusA, err := mirrorA.Update(ctx, HTTPFetcher{Base: origin.server.URL})
	if err != nil {
		t.Fatalf("Peer A update: %v", err)
	}
	if statusA.Size != 300 {
		t.Fatalf("Peer A size = %d, want 300", statusA.Size)
	}

	// Shut down origin! Everything from here on is 100% offline P2P over iroh.
	origin.server.Close()

	nodeA, err := NewNode(ctx, mirrorA, NodeOptions{
		BindAddr: netip.AddrPortFrom(netip.IPv6Loopback(), 0),
	})
	if err != nil {
		t.Fatalf("start nodeA: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = nodeA.Shutdown(shutCtx)
	}()

	// Decode Peer A's endpoint ticket just as the CLI does.
	peerAAddr, err := endpointticket.Decode(nodeA.Ticket())
	if err != nil {
		t.Fatalf("decode nodeA ticket: %v", err)
	}

	// Peer B: no upstream at all — only Peer A's iroh ticket.
	storeB, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	mirrorB, err := NewMirror(origin.verifier, storeB)
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewNode(ctx, mirrorB, NodeOptions{
		BindAddr:  netip.AddrPortFrom(netip.IPv6Loopback(), 0),
		Bootstrap: []netaddr.EndpointAddr{peerAAddr},
	})
	if err != nil {
		t.Fatalf("start nodeB: %v", err)
	}
	defer func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = nodeB.Shutdown(shutCtx)
	}()

	if err := nodeA.Topic().Joined(ctx); err != nil {
		t.Fatalf("nodeA topic join: %v", err)
	}
	if err := nodeB.Topic().Joined(ctx); err != nil {
		t.Fatalf("nodeB topic join: %v", err)
	}

	// Start Peer B's gossip follower so it syncs automatically on announcement.
	followCtx, followCancel := context.WithCancel(ctx)
	defer followCancel()
	go func() {
		_ = nodeB.Follow(followCtx)
	}()

	// Peer A broadcasts its signed checkpoint + derived manifest root.
	if err := nodeA.Announce(ctx); err != nil {
		t.Fatalf("nodeA announce: %v", err)
	}

	// Wait for Peer B to finish syncing from Peer A over iroh blobs.
	deadline := time.Now().Add(30 * time.Second)
	var statusB Status
	for {
		statusB, err = mirrorB.Status()
		if err == nil && statusB.Size == 300 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for Peer B to sync from Peer A (last err=%v, status=%+v)", err, statusB)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if statusB.Manifest != statusA.Manifest {
		t.Fatalf("Peer B manifest %v != Peer A manifest %v", statusB.Manifest, statusA.Manifest)
	}

	// Serve Peer B over local HTTP and verify with unmodified sumdb.NewClient!
	gwB := httptest.NewServer(&Gateway{Mirror: mirrorB})
	defer gwB.Close()

	client, ops := newTestSumDBClient(t, gwB.URL, origin.vkey)
	for _, idx := range []int{0, 1, 255, 256, 299} {
		modPath := "example.com/p2p/mod" + pad4(idx)
		modVer := "v1.0." + itoa(idx)
		lines, err := client.Lookup(modPath, modVer)
		if err != nil {
			t.Fatalf("offline sumdb.Client.Lookup(%s@%s) via Peer B: %v", modPath, modVer, err)
		}
		if len(lines) != 1 || !strings.HasPrefix(lines[0], modPath+" "+modVer+" h1:") {
			t.Fatalf("unexpected lines for %s@%s: %q", modPath, modVer, lines)
		}
	}
	if ops.secErr != "" {
		t.Fatalf("unexpected sumdb client security error: %s", ops.secErr)
	}
}

// TestP2PRejectsTamperedBlobAndSplitView verifies that Peer B rejects:
//  1. A peer serving corrupted blob bytes for a requested hash.
//  2. A peer announcing a split-view checkpoint at an overlapping tree size.
func TestP2PRejectsTamperedBlobAndSplitView(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	originA := newTestOrigin(t, "sum.sec.example")
	originA.addModules(t, "legit", 0, 64)

	storeA, _ := blobs.NewMemStore()
	mirrorA, _ := NewMirror(originA.verifier, storeA)
	stA, err := mirrorA.Update(ctx, HTTPFetcher{Base: originA.server.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, noteA, err := mirrorA.Head()
	if err != nil {
		t.Fatal(err)
	}

	// Tampered blob test: a BlobGetter that corrupts bytes fails verification
	// in SyncAnnouncement / Ingest.
	storeB, _ := blobs.NewMemStore()
	mirrorB, _ := NewMirror(originA.verifier, storeB)
	badGetter := func(ctx context.Context, h blobs.Hash) ([]byte, error) {
		data, err := blobs.ReadBlob(ctx, storeA, h)
		if err != nil {
			return nil, err
		}
		// Corrupt hash tiles (not the manifest hash sequences) so OpenIndex
		// succeeds and tile verification catches the forgery.
		if len(data) == 64*32 {
			corrupt := append([]byte(nil), data...)
			corrupt[0] ^= 0xff
			return corrupt, nil
		}
		return data, nil
	}
	ixBad, err := OpenIndex(ctx, badGetter, stA.Manifest, stA.Size)
	if err != nil {
		t.Fatalf("OpenIndex: %v", err)
	}
	if _, err := mirrorB.Ingest(ctx, ManifestFetcher(ixBad), noteA); err == nil {
		t.Fatal("expected tampered P2P tile to be rejected, got nil")
	}

	// Now sync mirrorB cleanly from Peer A over real iroh blobs.
	nodeA, err := NewNode(ctx, mirrorA, NodeOptions{
		BindAddr: netip.AddrPortFrom(netip.IPv6Loopback(), 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeA.Shutdown(context.Background())

	nodeB, err := NewNode(ctx, mirrorB, NodeOptions{
		BindAddr:  netip.AddrPortFrom(netip.IPv6Loopback(), 0),
		Bootstrap: []netaddr.EndpointAddr{nodeA.Addr()},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeB.Shutdown(context.Background())

	if _, err := nodeB.SyncAnnouncement(ctx, Announcement{
		Note:     noteA,
		Manifest: stA.Manifest,
		From:     nodeA.Endpoint().ID(),
	}); err != nil {
		t.Fatalf("clean SyncAnnouncement failed: %v", err)
	}

	// Now create a malicious Peer C with a split-view tree (size 96, same key,
	// different records) and try to sync Peer B from Peer C.
	originEvil := originA.cloneWithSameKey(t)
	originEvil.addModules(t, "evil", 0, 96)
	storeC, _ := blobs.NewMemStore()
	mirrorC, _ := NewMirror(originA.verifier, storeC)
	stC, err := mirrorC.Update(ctx, HTTPFetcher{Base: originEvil.server.URL})
	if err != nil {
		t.Fatal(err)
	}
	_, noteC, err := mirrorC.Head()
	if err != nil {
		t.Fatal(err)
	}
	nodeC, err := NewNode(ctx, mirrorC, NodeOptions{
		BindAddr: netip.AddrPortFrom(netip.IPv6Loopback(), 0),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer nodeC.Shutdown(context.Background())

	nodeB.AddPeer(nodeC.Addr())
	_, err = nodeB.SyncAnnouncement(ctx, Announcement{
		Note:     noteC,
		Manifest: stC.Manifest,
		From:     nodeC.Endpoint().ID(),
	})
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("split-view P2P sync error = %v, want ErrEquivocation", err)
	}
}

// TestNodeMDNSOption verifies that enabling iroh/mdns discovery starts and
// shuts down cleanly alongside a sumdbiroh Node.
func TestNodeMDNSOption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	origin := newTestOrigin(t, "sum.mdns.example")
	store, _ := blobs.NewMemStore()
	mirror, _ := NewMirror(origin.verifier, store)

	node, err := NewNode(ctx, mirror, NodeOptions{
		BindAddr:   netip.AddrPortFrom(netip.IPv6Loopback(), 0),
		EnableMDNS: true,
	})
	if err != nil {
		// Some restricted CI environments disallow multicast bind; skip only if
		// mDNS socket creation itself fails.
		if strings.Contains(err.Error(), "mdns") {
			t.Skipf("mDNS unavailable in this environment: %v", err)
		}
		t.Fatalf("NewNode with EnableMDNS: %v", err)
	}
	if node.Endpoint() == (*iroh.Endpoint)(nil) {
		t.Fatal("nil endpoint")
	}
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer shutCancel()
	if err := node.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
}
