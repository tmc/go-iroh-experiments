package sumdbiroh

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"sync"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/iroh/mdns"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"lukechampine.com/blake3"
)

// ServeBlobs returns an iroh.ProtocolHandler that serves blobs from store over
// the iroh blobs ALPN.
func ServeBlobs(store blobs.Store) iroh.ProtocolHandler {
	return blobStreamHandler{store: store}
}

type blobStreamHandler struct {
	store blobs.Store
}

func (h blobStreamHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
		return conn.AcceptStream(ctx)
	}, h.store)
}

// PeerBlobGetter returns a BlobGetter that fetches content-addressed blobs
// over the iroh blobs protocol from the addresses returned by peers, reusing
// one QUIC connection per peer and verifying that each returned blob hashes to
// the requested hash.
func PeerBlobGetter(ep *iroh.Endpoint, peers func() []netaddr.EndpointAddr) BlobGetter {
	var mu sync.Mutex
	conns := make(map[key.EndpointID]*iroh.Conn)
	dial := func(ctx context.Context, addr netaddr.EndpointAddr) (*iroh.Conn, error) {
		mu.Lock()
		defer mu.Unlock()
		if conn, ok := conns[addr.ID]; ok {
			return conn, nil
		}
		conn, err := ep.Connect(ctx, addr, blobs.ALPN)
		if err != nil {
			return nil, fmt.Errorf("sumdbiroh: dial blob peer %v: %w", addr.ID.Short(), err)
		}
		conns[addr.ID] = conn
		return conn, nil
	}
	forget := func(id key.EndpointID) {
		mu.Lock()
		defer mu.Unlock()
		delete(conns, id)
	}
	return func(ctx context.Context, hash blobs.Hash) ([]byte, error) {
		addrs := peers()
		if len(addrs) == 0 {
			return nil, fmt.Errorf("sumdbiroh: no peers for blob %v", hash)
		}
		var lastErr error
		for _, addr := range addrs {
			data, err := getBlobFromPeer(ctx, dial, forget, addr, hash)
			if err == nil {
				if got := blobs.Hash(blake3.Sum256(data)); got != hash {
					forget(addr.ID)
					lastErr = fmt.Errorf("sumdbiroh: peer %v returned tampered blob: got %v, want %v", addr.ID.Short(), got, hash)
					continue
				}
				return data, nil
			}
			lastErr = err
			if ctx.Err() != nil {
				break
			}
		}
		return nil, lastErr
	}
}

func getBlobFromPeer(ctx context.Context, dial func(context.Context, netaddr.EndpointAddr) (*iroh.Conn, error), forget func(key.EndpointID), addr netaddr.EndpointAddr, hash blobs.Hash) ([]byte, error) {
	conn, err := dial(ctx, addr)
	if err != nil {
		return nil, err
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		forget(addr.ID)
		return nil, fmt.Errorf("sumdbiroh: open blob stream: %w", err)
	}
	data, err := blobs.GetBlobBytes(ctx, stream, hash)
	if err != nil {
		forget(addr.ID)
		return nil, fmt.Errorf("sumdbiroh: get blob %v from %v: %w", hash, addr.ID.Short(), err)
	}
	return data, nil
}

// NodeOptions configures a P2P sumdbiroh Node.
type NodeOptions struct {
	// BindAddr is the UDP address to bind (default "[::1]:0").
	BindAddr netip.AddrPort

	// SecretKey is an optional endpoint secret key (generated if zero).
	SecretKey *key.SecretKey

	// Bootstrap lists initial peer addresses to connect to for gossip and blobs.
	Bootstrap []netaddr.EndpointAddr

	// EnableMDNS enables local-network peer discovery via github.com/tmc/go-iroh/iroh/mdns.
	EnableMDNS bool

	// Logf, when non-nil, logs background sync and peer events.
	Logf func(format string, args ...any)
}

// Node wires a Mirror to an iroh Endpoint, Router (blobs + gossip ALPNs),
// gossip Topic, and optional mDNS LAN discovery.
type Node struct {
	mirror *Mirror
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
	topic  *gossip.Topic
	mdns   *mdns.Discovery
	cancel context.CancelFunc
	logf   func(format string, args ...any)

	mu    sync.Mutex
	peers map[key.EndpointID]netaddr.EndpointAddr
}

// NewNode starts an iroh endpoint, router, gossip topic subscription, and
// optional mDNS discovery for m.
func NewNode(ctx context.Context, m *Mirror, opts NodeOptions) (*Node, error) {
	if m == nil {
		return nil, errors.New("sumdbiroh: nil mirror")
	}
	var sk key.SecretKey
	if opts.SecretKey != nil {
		sk = *opts.SecretKey
	} else {
		var err error
		sk, err = key.GenerateSecretKey()
		if err != nil {
			return nil, fmt.Errorf("sumdbiroh: generate secret key: %w", err)
		}
	}
	bindAddr := opts.BindAddr
	if !bindAddr.IsValid() {
		bindAddr = netip.AddrPortFrom(netip.IPv6Loopback(), 0)
	}

	epOpts := []iroh.Option{
		iroh.WithSecretKey(sk),
		iroh.WithBindAddr(bindAddr),
	}
	nodeCtx, cancel := context.WithCancel(context.Background())
	var disc *mdns.Discovery
	if opts.EnableMDNS {
		id, err := key.NewEndpointID(sk.Public().Bytes())
		if err != nil {
			cancel()
			return nil, fmt.Errorf("sumdbiroh: derive endpoint ID: %w", err)
		}
		disc = mdns.New(id)
		lookup := &iroh.AddressLookupServices{}
		lookup.AddPublisher(disc)
		lookup.AddResolver(disc)
		epOpts = append(epOpts, iroh.WithAddressLookup(lookup))
	}

	ep, err := iroh.Bind(ctx, epOpts...)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("sumdbiroh: bind iroh endpoint: %w", err)
	}
	if disc != nil {
		go func() {
			if err := disc.Start(nodeCtx); err != nil && nodeCtx.Err() == nil && opts.Logf != nil {
				opts.Logf("mdns discovery: %v", err)
			}
		}()
	}

	gg := gossip.NewGossip(ep)
	handlers := map[string]iroh.ProtocolHandler{
		gossip.ALPN: gg.Handler(),
		blobs.ALPN:  ServeBlobs(m.Blobs()),
	}
	router, err := iroh.NewRouter(ep, handlers, nil)
	if err != nil {
		gg.Shutdown(ctx)
		_ = ep.Shutdown(ctx)
		cancel()
		return nil, fmt.Errorf("sumdbiroh: start iroh router: %w", err)
	}

	topic, err := gg.Subscribe(ctx, TopicID(m.Origin()), opts.Bootstrap)
	if err != nil {
		_ = router.Shutdown(ctx)
		gg.Shutdown(ctx)
		_ = ep.Shutdown(ctx)
		cancel()
		return nil, fmt.Errorf("sumdbiroh: subscribe gossip topic: %w", err)
	}

	n := &Node{
		mirror: m,
		ep:     ep,
		gossip: gg,
		router: router,
		topic:  topic,
		mdns:   disc,
		cancel: cancel,
		logf:   opts.Logf,
		peers:  make(map[key.EndpointID]netaddr.EndpointAddr),
	}
	for _, addr := range opts.Bootstrap {
		n.peers[addr.ID] = addr
	}
	return n, nil
}

// Mirror returns the underlying Mirror.
func (n *Node) Mirror() *Mirror { return n.mirror }

// Endpoint returns the iroh Endpoint.
func (n *Node) Endpoint() *iroh.Endpoint { return n.ep }

// Topic returns the gossip Topic for the log.
func (n *Node) Topic() *gossip.Topic { return n.topic }

// Addr returns the node's dialable iroh EndpointAddr.
func (n *Node) Addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

// Ticket returns the encoded endpoint ticket string for sharing out-of-band.
func (n *Node) Ticket() string {
	return endpointticket.Encode(n.Addr())
}

// AddPeer registers a peer address for blob fetching.
func (n *Node) AddPeer(addr netaddr.EndpointAddr) {
	n.mu.Lock()
	n.peers[addr.ID] = addr
	n.mu.Unlock()
}

// Peers returns a snapshot of known peer addresses.
func (n *Node) Peers() []netaddr.EndpointAddr {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]netaddr.EndpointAddr, 0, len(n.peers))
	for _, addr := range n.peers {
		out = append(out, addr)
	}
	return out
}

// BlobGetter returns a BlobGetter that fetches blobs from the node's known peers.
func (n *Node) BlobGetter() BlobGetter {
	return PeerBlobGetter(n.ep, n.Peers)
}

// Announce broadcasts the mirror's current head and manifest root on gossip.
func (n *Node) Announce(ctx context.Context) error {
	return n.mirror.Announce(ctx, n.topic, n.ep.ID())
}

// SyncAnnouncement ingests a peer's announced checkpoint and tiles over iroh
// blobs, using the manifest root carried in ann.
func (n *Node) SyncAnnouncement(ctx context.Context, ann Announcement) (Status, error) {
	cp, err := ParseCheckpoint(ann.Note, n.mirror.Verifier(), n.mirror.Origin())
	if err != nil {
		return Status{}, err
	}
	if ann.Manifest == (blobs.Hash{}) {
		return Status{}, errors.New("sumdbiroh: announcement has empty manifest hash")
	}
	ix, err := OpenIndex(ctx, n.BlobGetter(), ann.Manifest, cp.Tree.N)
	if err != nil {
		return Status{}, err
	}
	status, err := n.mirror.Ingest(ctx, ManifestFetcher(ix), ann.Note)
	if err != nil {
		return Status{}, err
	}
	n.mirror.SetPeerIndex(ix)
	return status, nil
}

// Follow listens for gossip announcements until ctx is cancelled, syncing new
// verified checkpoints and tiles from peers over iroh blobs.
func (n *Node) Follow(ctx context.Context) error {
	for event, err := range n.topic.Events() {
		if ctx.Err() != nil {
			return nil
		}
		if err != nil || event.Kind != gossip.Received {
			continue
		}
		var ann Announcement
		if err := ann.UnmarshalBinary(event.Content); err != nil {
			continue
		}
		if ann.From == n.ep.ID() {
			continue
		}
		if _, err := n.SyncAnnouncement(ctx, ann); err != nil && n.logf != nil {
			n.logf("sync announcement from %v: %v", ann.From.Short(), err)
		}
	}
	return errors.New("sumdbiroh: gossip topic closed")
}

// Shutdown closes the gossip topic, router, mDNS discovery, and iroh endpoint.
func (n *Node) Shutdown(ctx context.Context) error {
	n.cancel()
	if n.topic != nil {
		_ = n.topic.Close()
	}
	var firstErr error
	if n.router != nil {
		if err := n.router.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if n.gossip != nil {
		n.gossip.Shutdown(ctx)
	}
	if n.ep != nil {
		if err := n.ep.Shutdown(ctx); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
