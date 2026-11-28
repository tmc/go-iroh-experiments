package goproxyiroh

import (
	"context"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/module"
)

// A peer is one in-process iroh endpoint with gossip registered, plus any
// extra protocol handlers.
type peer struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newPeer(t *testing.T, ctx context.Context, extra map[string]iroh.ProtocolHandler) *peer {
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
	p := &peer{ep: ep, gossip: gg, router: router}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = p.router.Shutdown(ctx)
		p.gossip.Shutdown(ctx)
		_ = p.ep.Shutdown(ctx)
	})
	return p
}

func (p *peer) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(p.ep.ID()).WithIP(p.ep.LocalAddr())
}

func (p *peer) join(t *testing.T, ctx context.Context, topic gossip.TopicID, bootstrap []netaddr.EndpointAddr) *gossip.Topic {
	t.Helper()
	sub, err := p.gossip.Subscribe(ctx, topic, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sub.Close() })
	return sub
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

// A testSwarm is two gateways on loopback iroh endpoints: A with a working
// upstream proxy, and B, joined by A's ticket, whose upstream fails every
// request. Anything B serves, it served from the swarm.
type testSwarm struct {
	files Files
	nodeA *Node
	nodeB *Node
	peerA *peer
	peerB *peer
	a     *httptest.Server
	b     *httptest.Server
	up    *upstream
	dead  *upstream
}

func newTestSwarm(t *testing.T, ctx context.Context) *testSwarm {
	t.Helper()
	files := newFixtureFiles(t)
	s := &testSwarm{files: files, up: newUpstream(t, files), dead: newFailingUpstream(t)}

	nodeA, err := NewSwarm()
	if err != nil {
		t.Fatal(err)
	}
	s.nodeA = nodeA
	s.peerA = newPeer(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: nodeA.Blobs()},
		docs.ALPN: &docs.Handler{
			Store:     nodeA.Doc(),
			BlobStore: nodeA.Blobs(),
			Allow:     func(ns docs.NamespaceID, _ key.EndpointID) bool { return ns == nodeA.Namespace() },
		},
	})
	ticket := nodeA.Ticket([]netaddr.EndpointAddr{s.peerA.addr()})
	secret, ok := ticket.Capability().Secret()
	if !ok {
		t.Fatal("swarm ticket carries no write capability")
	}

	s.peerB = newPeer(t, ctx, nil)
	nodeB := newJoinedNode(t, secret, PeerBlobGetter(s.peerB.ep, func() []netaddr.EndpointAddr {
		return ticket.Nodes()
	}))
	s.nodeB = nodeB

	// Both sides subscribe before either waits: a topic counts as joined
	// once a neighbor is there, and A has no bootstrap peers of its own.
	topicA := s.peerA.join(t, ctx, nodeA.Topic(), nil)
	topicB := s.peerB.join(t, ctx, nodeB.Topic(), []netaddr.EndpointAddr{s.peerA.addr()})
	for _, topic := range []*gossip.Topic{topicA, topicB} {
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("join gossip topic: %v", err)
		}
	}
	go nodeB.Follow(ctx, topicB)

	s.a = httptest.NewServer(&Gateway{
		Node:     nodeA,
		Upstream: s.up.URL,
		Topic:    topicA,
		Self:     s.peerA.ep.ID(),
		Ticket:   func() docs.DocTicket { return ticket },
		Logf:     t.Logf,
	})
	t.Cleanup(s.a.Close)
	s.b = httptest.NewServer(&Gateway{
		Node:     nodeB,
		Upstream: s.dead.URL,
		Topic:    topicB,
		Self:     s.peerB.ep.ID(),
		Logf:     t.Logf,
	})
	t.Cleanup(s.b.Close)
	return s
}

// syncB pulls A's index into B's replica.
func (s *testSwarm) syncB(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := docs.Sync(ctx, s.peerB.ep, s.peerA.addr(), s.nodeA.Namespace(), s.nodeB.Doc(), s.nodeB.Blobs(), docs.DefaultSyncConfig()); err != nil {
		t.Fatalf("docs sync: %v", err)
	}
}

// get fetches one path from a gateway and returns the body and status.
func get(t *testing.T, ctx context.Context, server *httptest.Server, path string) ([]byte, int) {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("GET %s: %v", path, err)
	}
	return body, resp.StatusCode
}

// TestNetworkTwoGateways runs the whole flow over real loopback endpoints:
// gateway A fills the swarm from its upstream proxy, and gateway B, whose
// own upstream fails every request, serves the same bytes from the swarm.
func TestNetworkTwoGateways(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	s := newTestSwarm(t, ctx)

	paths := map[string]string{
		"info":   "/example.com/fixture/@v/v1.0.0.info",
		"mod":    "/example.com/fixture/@v/v1.0.0.mod",
		"zip":    "/example.com/fixture/@v/v1.0.0.zip",
		"latest": "/example.com/fixture/@latest",
		"list":   "/example.com/fixture/@v/list",
	}
	want := make(map[string][]byte)
	for name, path := range paths {
		body, status := get(t, ctx, s.a, path)
		if status != http.StatusOK {
			t.Fatalf("gateway A %s = %d, want 200", path, status)
		}
		want[name] = body
	}
	if got := string(want["mod"]); got != string(s.files.Mod) {
		t.Fatalf("gateway A .mod = %q, want the upstream bytes %q", got, s.files.Mod)
	}

	// The announcement reaches B before any index sync, so B can serve the
	// version from the swarm on the strength of the gossip hint alone.
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, ok := s.nodeB.Bundle(fixture); ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("gateway B never heard the published version on gossip")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if provider, ok := s.nodeB.Provider(fixture); !ok || provider != s.peerA.ep.ID() {
		t.Errorf("Provider(%v) = %v, %v, want %v", fixture, provider, ok, s.peerA.ep.ID())
	}
	if body, status := get(t, ctx, s.b, paths["mod"]); status != http.StatusOK || string(body) != string(want["mod"]) {
		t.Fatalf("gateway B .mod from a gossip hint = %d, %q", status, body)
	}

	// With the index synced, every version file and @latest is served from
	// the swarm, byte for byte as A serves it.
	s.syncB(t, ctx)
	for _, name := range []string{"info", "mod", "zip", "latest"} {
		body, status := get(t, ctx, s.b, paths[name])
		if status != http.StatusOK {
			t.Errorf("gateway B %s = %d, want 200", paths[name], status)
			continue
		}
		if string(body) != string(want[name]) {
			t.Errorf("gateway B %s served %d bytes, want A's %d", paths[name], len(body), len(want[name]))
		}
	}
	if got := s.dead.requests(); len(got) != 0 {
		t.Errorf("gateway B asked its upstream for %q, want nothing", got)
	}

	// A list request is the one place a gateway consults its upstream even
	// when the swarm can answer, so that new versions are not missed. The
	// failure is tolerated and the swarm's own versions are served.
	body, status := get(t, ctx, s.b, paths["list"])
	if status != http.StatusOK || string(body) != string(want["list"]) {
		t.Errorf("gateway B list = %d, %q, want 200, %q", status, body, want["list"])
	}
	for _, path := range s.dead.requests() {
		if !strings.HasSuffix(path, "/@v/list") {
			t.Errorf("gateway B asked its upstream for %q, want only list refreshes", path)
		}
	}

	// Everything B served is now B's own: a gateway mirrors what it
	// fetched, so the next gateway can fetch it from B instead.
	for _, which := range []File{Info, Mod, Zip} {
		if err := held(ctx, s.nodeB, fixture, which); err != nil {
			t.Errorf("gateway B does not hold %s%s after serving it: %v", fixture, which, err)
		}
	}
}

// held reports whether the node holds one file of a version in its own blob
// store, without asking a peer.
func held(ctx context.Context, n *Node, mv module.Version, which File) error {
	hash, ok := indexLookup(n.doc, n.Namespace(), mv)
	if !ok {
		return ErrNotFound
	}
	data, err := blobs.ReadBlob(ctx, n.store, hash)
	if err != nil {
		return err
	}
	bundle, err := ParseBundle(data)
	if err != nil {
		return err
	}
	_, err = blobs.ReadBlob(ctx, n.store, bundle.Hash(which))
	return err
}
