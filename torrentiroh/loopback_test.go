package torrentiroh

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/contentdiscovery"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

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

// countingStore records which blobs were served, so a test can prove that a
// resumed download did not re-fetch what it already had.
type countingStore struct {
	inner blobs.Store
	delay time.Duration // slows serving so a test can interrupt mid-download

	mu     sync.Mutex
	opened map[blobs.Hash]int
}

func newCountingStore(inner blobs.Store) *countingStore {
	return &countingStore{inner: inner, opened: make(map[blobs.Hash]int)}
}

func (s *countingStore) Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error) {
	s.mu.Lock()
	s.opened[hash]++
	delay := s.delay
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(delay):
		}
	}
	return s.inner.Open(ctx, hash)
}

// setDelay slows every subsequent blob open.
func (s *countingStore) setDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

func (s *countingStore) count(hash blobs.Hash) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.opened[hash]
}

func (s *countingStore) reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.opened = make(map[blobs.Hash]int)
}

// lyingStore serves one piece as the bytes of another. The substituted blob is
// internally consistent, so the lie is caught only by the hash the client
// asked for, which is the point.
type lyingStore struct {
	inner     blobs.Store
	requested blobs.Hash
	served    blobs.Hash
}

func (s lyingStore) Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error) {
	if hash == s.requested {
		return s.inner.Open(ctx, s.served)
	}
	return s.inner.Open(ctx, hash)
}

// testNode is one endpoint with a blob store, a client, and a router.
type testNode struct {
	t      *testing.T
	ep     *iroh.Endpoint
	store  *blobs.FSStore
	client *Client
	counts *countingStore
	router *iroh.Router
}

// newTestNode binds a loopback endpoint with a fresh blob store. serve
// controls whether it answers blob and availability requests.
func newTestNode(t *testing.T, ctx context.Context, dir string, discovery Discovery, serve bool) *testNode {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	store, err := blobs.NewFSStore(dir)
	if err != nil {
		t.Fatalf("NewFSStore: %v", err)
	}
	c, err := NewClient(store, discovery, EndpointDialer(ep), testPolicy())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	n := &testNode{t: t, ep: ep, store: store, client: c, counts: newCountingStore(store)}
	if serve {
		n.serve(ctx, n.counts)
	}
	return n
}

// serve starts a router answering the blob protocol from blobStore and the
// availability protocol from the node's client.
func (n *testNode) serve(ctx context.Context, blobStore blobs.Store) {
	n.t.Helper()
	router, err := iroh.NewRouter(n.ep, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: blobStore},
		ALPN:       Handler{Source: n.client},
	}, nil)
	if err != nil {
		n.t.Fatalf("NewRouter: %v", err)
	}
	n.router = router
	n.t.Cleanup(func() { _ = router.Shutdown(context.Background()) })
}

func (n *testNode) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

// testTracker runs a content tracker on its own loopback endpoint.
type testTracker struct {
	ep *iroh.Endpoint
}

func newTestTracker(t *testing.T, ctx context.Context) *testTracker {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatalf("bind tracker: %v", err)
	}
	t.Cleanup(func() { _ = ep.Shutdown(context.Background()) })
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{
		contentdiscovery.ALPN: contentdiscovery.NewTrackerHandler(contentdiscovery.NewStore(time.Hour)),
	}, nil)
	if err != nil {
		t.Fatalf("tracker router: %v", err)
	}
	t.Cleanup(func() { _ = router.Shutdown(context.Background()) })
	return &testTracker{ep: ep}
}

func (tr *testTracker) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(tr.ep.ID()).WithIP(tr.ep.LocalAddr())
}

// addressBook is the stand-in for an iroh discovery service: a tracker answers
// with endpoint keys, and something has to turn a key into a dialable address.
type addressBook struct {
	mu    sync.Mutex
	addrs map[key.EndpointID]netaddr.EndpointAddr
}

func newAddressBook() *addressBook {
	return &addressBook{addrs: make(map[key.EndpointID]netaddr.EndpointAddr)}
}

func (b *addressBook) add(addr netaddr.EndpointAddr) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.addrs[addr.ID] = addr
}

func (b *addressBook) locate(id key.EndpointID) (netaddr.EndpointAddr, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	addr, ok := b.addrs[id]
	return addr, ok
}
