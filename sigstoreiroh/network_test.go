package sigstoreiroh

import (
	"context"
	"crypto/rand"
	"maps"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// testNode is one in-process iroh endpoint with gossip registered, plus any
// extra protocol handlers.
type testNode struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newTestNode(t *testing.T, ctx context.Context, extra map[string]iroh.ProtocolHandler) *testNode {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	gg := gossip.NewGossip(ep)
	handlers := map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}
	maps.Copy(handlers, extra)
	router, err := iroh.NewRouter(ep, handlers, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		t.Fatal(err)
	}
	n := &testNode{ep: ep, gossip: gg, router: router}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.router.Shutdown(ctx)
		n.gossip.Shutdown(ctx)
		_ = n.ep.Shutdown(ctx)
	})
	return n
}

func (n *testNode) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

// blobStreamHandler serves every stream of a blobs-ALPN connection from a
// local store.
type blobStreamHandler struct {
	store blobs.Store
}

func (h blobStreamHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
		return conn.AcceptStream(ctx)
	}, h.store)
}

// TestNetworkMirrorFromPeer is the whole experiment in one test. Mirror A
// ingests a synthetic tlog-tiles log over HTTP. Mirror B ingests only from
// A, over the iroh blobs protocol, with no HTTP base at all: it learns the
// tree from A's gossip announcement and resolves every tile through the
// manifest root that announcement carried. Both must derive the identical
// manifest, B's gateway must serve tiles byte-identical to the origin's, an
// unmodified tlog-tiles reader must verify an inclusion proof against B, and
// a witness cosignature must make B's head fresh until the clock passes the
// policy window.
func TestNetworkMirrorFromPeer(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	// The origin: a synthetic log served over HTTP, cosigned by one
	// witness whose clock the test controls.
	clock := time.Unix(1700000000, 0).UTC()
	now := func() time.Time { return clock }
	l, log := newTestLog(t)
	witnessKey := l.cosign(t, "witness.example.com", now)
	l.add(t, 600)
	origin := l.server(t)
	log.Base = origin.URL

	policy := func() *Policy {
		p, err := NewPolicy(log, []note.Verifier{witnessKey}, 1, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		p.Now = now
		return p
	}

	// Mirror A ingests from the origin over HTTP.
	storeA, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	mirrorA, err := NewMirror(policy(), storeA)
	if err != nil {
		t.Fatal(err)
	}
	statusA, err := mirrorA.Update(ctx, HTTPFetcher{Base: log.Base})
	if err != nil {
		t.Fatal(err)
	}
	if statusA.Size != 600 || !statusA.Fresh {
		t.Fatalf("mirror A status = %+v, want size 600 and fresh", statusA)
	}

	// Mirror B knows no read base: it can only reach the log through A.
	logB := log
	logB.Base = ""
	storeB, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	policyB, err := NewPolicy(logB, []note.Verifier{witnessKey}, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	policyB.Now = now
	mirrorB, err := NewMirror(policyB, storeB)
	if err != nil {
		t.Fatal(err)
	}

	nodeA := newTestNode(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: mirrorA.Blobs()},
	})
	nodeB := newTestNode(t, ctx, nil)

	topicA, err := nodeA.gossip.Subscribe(ctx, log.Topic(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer topicA.Close()
	topicB, err := nodeB.gossip.Subscribe(ctx, log.Topic(), []netaddr.EndpointAddr{nodeA.addr()})
	if err != nil {
		t.Fatal(err)
	}
	defer topicB.Close()
	for _, topic := range []*gossip.Topic{topicA, topicB} {
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("topic join: %v", err)
		}
	}

	announcements := make(chan Announcement, 16)
	go func() {
		for ev, err := range topicB.Events() {
			if err != nil || ev.Kind != gossip.Received {
				continue
			}
			var a Announcement
			if a.UnmarshalBinary(ev.Content) == nil {
				announcements <- a
			}
		}
	}()
	if err := mirrorA.Announce(ctx, topicA); err != nil {
		t.Fatal(err)
	}
	var announced Announcement
	select {
	case announced = <-announcements:
	case <-ctx.Done():
		t.Fatal("timed out waiting for mirror A's announcement")
	}

	// B resolves every tile through A's manifest, fetching blobs over the
	// blobs ALPN. Nothing else reaches the origin.
	get := tlogiroh.DialBlobGetter(nodeB.ep, nodeA.addr())
	peer, err := OpenIndex(ctx, get, announced.Manifest, statusA.Size)
	if err != nil {
		t.Fatal(err)
	}
	statusB, err := mirrorB.Ingest(ctx, peer, announced.Note)
	if err != nil {
		t.Fatal(err)
	}

	// The central claim: independent ingests converge on one manifest.
	if statusB.Manifest != statusA.Manifest {
		t.Fatalf("mirror B manifest %v, mirror A manifest %v", statusB.Manifest, statusA.Manifest)
	}
	if statusB.Size != statusA.Size || statusB.Root != statusA.Root {
		t.Fatalf("mirror B head %d/%v, mirror A head %d/%v", statusB.Size, statusB.Root, statusA.Size, statusA.Root)
	}

	// B's gateway serves the tlog-tiles read API. Every resource must be
	// byte-identical to the origin's.
	gateway := httptest.NewServer(&Gateway{Mirror: mirrorB, Logf: t.Logf})
	defer gateway.Close()
	client := HTTPFetcher{Base: gateway.URL}
	for _, tile := range Tiles(statusA.Size) {
		want, err := l.Fetch(ctx, TilePath(tile))
		if err != nil {
			t.Fatal(err)
		}
		got, err := client.Fetch(ctx, TilePath(tile))
		if err != nil {
			t.Fatalf("gateway %s: %v", TilePath(tile), err)
		}
		if string(got) != string(want) {
			t.Fatalf("gateway served %s differently from the origin", TilePath(tile))
		}
	}
	cp, err := client.Fetch(ctx, "checkpoint")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := policy().Open(cp); err != nil {
		t.Fatalf("gateway checkpoint does not satisfy the policy: %v", err)
	}

	// An ordinary tlog-tiles reader, which knows nothing of iroh, verifies
	// an inclusion proof against the gateway.
	tree := tlog.Tree{N: statusB.Size, Hash: statusB.Root}
	reader := tlog.TileHashReader(tree, httpTiles{ctx: ctx, fetch: client})
	for _, index := range []int64{0, 255, 256, 599} {
		proof, err := tlog.ProveRecord(tree.N, index, reader)
		if err != nil {
			t.Fatalf("prove entry %d against the gateway: %v", index, err)
		}
		if err := tlog.CheckRecord(proof, tree.N, tree.Hash, index, tlog.RecordHash(l.entries[index])); err != nil {
			t.Fatalf("check entry %d against the gateway: %v", index, err)
		}
	}

	// The search index B derived answers for entries it never saw indexed
	// by anyone: the keys came out of the entry bundles themselves.
	result, err := mirrorB.Search(ctx, DigestKey(testDigestBytes(42)))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Hits) != 1 || result.Hits[0].Index != 42 {
		t.Fatalf("mirror B search = %+v, want one hit at 42", result.Hits)
	}

	// Freshness: the witness cosignature is inside the window now and
	// outside it once the clock moves past MaxAge.
	if s, err := mirrorB.Status(); err != nil || !s.Fresh {
		t.Fatalf("mirror B status = %+v, %v, want fresh", s, err)
	}
	clock = clock.Add(2 * time.Hour)
	if s, err := mirrorB.Status(); err != nil || s.Fresh {
		t.Fatalf("mirror B status after the window = %+v, %v, want stale", s, err)
	}
	if _, _, err := policyB.Open(announced.Note); err == nil {
		t.Fatal("a stale checkpoint still satisfies the policy")
	}
}

// httpTiles reads tiles for tlog.TileHashReader over the tlog-tiles HTTP
// API, as an ordinary reader of the log would.
type httpTiles struct {
	ctx   context.Context
	fetch Fetcher
}

func (h httpTiles) Height() int { return TileHeight }

func (h httpTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, t := range tiles {
		b, err := h.fetch.Fetch(h.ctx, TilePath(t))
		if err != nil {
			return nil, err
		}
		data[i] = b
	}
	return data, nil
}

func (h httpTiles) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

// TestNetworkWitnessCosigns runs a witness over the swarm: it mirrors the
// log itself, cosigns the announcement it hears, and rebroadcasts, which is
// what turns an unwitnessed checkpoint into one a K=1 policy accepts.
func TestNetworkWitnessCosigns(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	clock := time.Unix(1700000000, 0).UTC()
	now := func() time.Time { return clock }
	l, log := newTestLog(t)
	l.add(t, 300)
	origin := l.server(t)
	log.Base = origin.URL

	// The witness mirrors the log so it proves consistency from tiles it
	// verified itself, then cosigns.
	witnessMirror := newTestMirror(t, log)
	if _, err := witnessMirror.Update(ctx, HTTPFetcher{Base: log.Base}); err != nil {
		t.Fatal(err)
	}
	skey, _, err := GenerateCosignerKey(rand.Reader, "witness.swarm.example")
	if err != nil {
		t.Fatal(err)
	}
	cosigner, err := NewCosigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	cosigner.Now = now
	witness := NewWitness(cosigner, witnessMirror)

	// A reader that demands one cosignature refuses the origin's own
	// checkpoint and accepts the witness's.
	strict, err := NewPolicy(log, []note.Verifier{witness.Verifier()}, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	strict.Now = now
	unwitnessed := l.checkpoint(t)
	if _, _, err := strict.Open(unwitnessed); err == nil {
		t.Fatal("a K=1 policy accepted an uncosigned checkpoint")
	}
	cosigned, err := witness.Cosign(ctx, unwitnessed)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := strict.Open(cosigned); err != nil {
		t.Fatalf("policy rejected the cosigned checkpoint: %v", err)
	}

	// The witness proves consistency before cosigning growth, and refuses
	// a tree it cannot check.
	l.add(t, 300)
	grown := l.checkpoint(t)
	if _, err := witness.Cosign(ctx, grown); err == nil {
		t.Fatal("witness cosigned a tree it had not mirrored")
	}
	if _, err := witnessMirror.Update(ctx, HTTPFetcher{Base: log.Base}); err != nil {
		t.Fatal(err)
	}
	if _, err := witness.Cosign(ctx, grown); err != nil {
		t.Fatalf("witness refused a consistent tree it holds: %v", err)
	}
	if head, ok := witness.Head(); !ok || head.Tree.N != 600 {
		t.Fatalf("witness head = %+v %v, want size 600", head, ok)
	}
	if _, err := witness.Cosign(ctx, unwitnessed); err == nil {
		t.Fatal("witness cosigned a rollback")
	}
}
