package goproxyiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/module"
)

// ErrNotFound reports a module version the swarm does not hold.
var ErrNotFound = errors.New("goproxyiroh: version not in swarm")

// ErrReadOnly reports an attempt to publish through a read-only mirror node.
var ErrReadOnly = errors.New("goproxyiroh: read-only node")

// A BlobGetter fetches the content of one blob by hash from swarm peers.
// Implementations must return the full verified blob bytes or an error.
type BlobGetter func(ctx context.Context, hash blobs.Hash) ([]byte, error)

const (
	defaultParallelThreshold = 64 << 10  // 64 KiB
	defaultParallelRangeSize = 256 << 10 // 256 KiB (multiple of blobs.ChunkSize)
	defaultParallelism       = 4
	defaultParallelRetries   = 1
)

// PeerBlobGetterOptions configures chunked and parallel blob fetching in
// [PeerBlobGetterWithOptions]. Zero values select sensible defaults.
type PeerBlobGetterOptions struct {
	// ParallelThreshold is the minimum blob size in bytes to fetch with
	// [blobs.DownloadBlobParallel]. Smaller blobs use [blobs.DownloadBlobChunks].
	ParallelThreshold uint64

	// RangeSize is the chunk-aligned byte range per parallel worker.
	// Must be a multiple of [blobs.ChunkSize] when non-zero.
	RangeSize uint64

	// Parallelism is the maximum number of concurrent range streams.
	Parallelism int

	// Retries is the per-range retry count after the first attempt.
	Retries int
}

// PeerBlobGetter returns a BlobGetter that fetches blobs over the iroh
// blobs protocol, trying the addresses peers reports in order and reusing
// one connection per address. Small blobs are fetched with verified
// [blobs.DownloadBlobChunks] and larger blobs (such as module zips) are
// fetched in parallel across available peers with [blobs.DownloadBlobParallel].
// peers is called for each fetch, so a caller may grow the peer set as the
// swarm changes.
func PeerBlobGetter(ep *iroh.Endpoint, peers func() []netaddr.EndpointAddr) BlobGetter {
	return PeerBlobGetterWithOptions(ep, peers, PeerBlobGetterOptions{})
}

// PeerBlobGetterWithOptions is like [PeerBlobGetter] with explicit chunked and
// parallel download tuning.
func PeerBlobGetterWithOptions(ep *iroh.Endpoint, peers func() []netaddr.EndpointAddr, opts PeerBlobGetterOptions) BlobGetter {
	if opts.ParallelThreshold == 0 {
		opts.ParallelThreshold = defaultParallelThreshold
	}
	if opts.RangeSize == 0 {
		opts.RangeSize = defaultParallelRangeSize
	}
	if opts.Parallelism <= 0 {
		opts.Parallelism = defaultParallelism
	}
	if opts.Retries <= 0 {
		opts.Retries = defaultParallelRetries
	}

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
			return nil, fmt.Errorf("goproxyiroh: dial blob provider: %w", err)
		}
		conns[addr.ID] = conn
		return conn, nil
	}
	forget := func(id key.EndpointID) {
		mu.Lock()
		defer mu.Unlock()
		delete(conns, id)
	}
	openPeer := func(ctx context.Context, addr netaddr.EndpointAddr) (blobs.BidiStream, error) {
		conn, err := dial(ctx, addr)
		if err != nil {
			return nil, err
		}
		stream, err := conn.OpenStreamSync(ctx)
		if err != nil {
			forget(addr.ID)
			return nil, fmt.Errorf("goproxyiroh: open blob stream: %w", err)
		}
		return stream, nil
	}

	return func(ctx context.Context, hash blobs.Hash) ([]byte, error) {
		addrs := peers()
		if len(addrs) == 0 {
			return nil, fmt.Errorf("goproxyiroh: no peers for blob %v", hash)
		}

		// Probe the verified size and chunk 0 in a single round trip.
		var head bytes.Buffer
		var size uint64
		var probedAddr netaddr.EndpointAddr
		var lastErr error
		probed := false
		for _, addr := range addrs {
			head.Reset()
			stream, err := openPeer(ctx, addr)
			if err != nil {
				lastErr = err
				if ctx.Err() != nil {
					break
				}
				continue
			}
			size, err = blobs.DownloadBlobChunks(ctx, stream, hash, blobs.RangeChunks(0, 1), &head)
			if err == nil {
				probedAddr = addr
				probed = true
				break
			}
			forget(addr.ID)
			lastErr = fmt.Errorf("goproxyiroh: probe blob %v from %v: %w", hash, addr.ID.Short(), err)
			if ctx.Err() != nil {
				break
			}
		}
		if !probed {
			return nil, lastErr
		}
		if size <= uint64(head.Len()) {
			out := make([]byte, size)
			copy(out, head.Bytes()[:size])
			return out, nil
		}

		// Blobs above ParallelThreshold download verified ranges in parallel,
		// striping across all available peers.
		if size > opts.ParallelThreshold {
			buf := make([]byte, size)
			var next atomic.Uint64
			open := func(ctx context.Context) (blobs.BidiStream, error) {
				start := int(next.Add(1)-1) % len(addrs)
				var err error
				for i := range addrs {
					addr := addrs[(start+i)%len(addrs)]
					var s blobs.BidiStream
					s, err = openPeer(ctx, addr)
					if err == nil {
						return s, nil
					}
					if ctx.Err() != nil {
						break
					}
				}
				return nil, err
			}
			if err := blobs.DownloadBlobParallel(ctx, open, hash, &sliceWriterAt{buf: buf}, blobs.ParallelDownloadOptions{
				Size:        size,
				RangeSize:   opts.RangeSize,
				Parallelism: opts.Parallelism,
				Retries:     opts.Retries,
			}); err != nil {
				return nil, fmt.Errorf("goproxyiroh: parallel download %v: %w", hash, err)
			}
			return buf, nil
		}

		// Medium blobs fetch the remaining chunks without re-transferring chunk 0.
		var tail bytes.Buffer
		tail.Grow(int(size) - head.Len())
		stream, err := openPeer(ctx, probedAddr)
		if err != nil {
			return nil, err
		}
		if _, err := blobs.DownloadBlobChunks(ctx, stream, hash, blobs.RangeChunksFrom(1), &tail); err != nil {
			forget(probedAddr.ID)
			return nil, fmt.Errorf("goproxyiroh: download blob %v from %v: %w", hash, probedAddr.ID.Short(), err)
		}
		out := make([]byte, 0, size)
		out = append(out, head.Bytes()...)
		out = append(out, tail.Bytes()...)
		return out, nil
	}
}

type sliceWriterAt struct {
	buf []byte
}

func (w *sliceWriterAt) WriteAt(p []byte, off int64) (int, error) {
	if off < 0 || off+int64(len(p)) > int64(len(w.buf)) {
		return 0, io.ErrShortWrite
	}
	return copy(w.buf[off:], p), nil
}

// A Node is one member of a goproxyiroh swarm: a blob store holding module
// files, a replica of the shared index doc, and the keys to write to it.
// Serve a node to the swarm by registering its blob store with the iroh
// blobs protocol and its doc store with the iroh docs sync protocol, as
// [Gateway] does; keeping the replica in sync is the caller's concern
// ([docs.Sync], [docs.SyncTicket], [docs.StartLiveSync]).
//
// A Node is safe for concurrent use.
type Node struct {
	store    blobs.Store
	doc      *docs.MemoryStore
	nsID     docs.NamespaceID
	ns       docs.NamespaceSecret
	canWrite bool
	author   docs.Author
	get      BlobGetter

	mu    sync.Mutex
	hints map[module.Version]Published
}

// NewNode returns a node holding blobs in store, which must accept new
// blobs ([blobs.Sink]), and its index replica in doc, writing entries in
// namespace ns with a freshly generated author key. get fetches blobs the
// node does not hold from swarm peers; a nil get confines the node to what
// it stores itself.
func NewNode(store blobs.Store, doc *docs.MemoryStore, ns docs.NamespaceSecret, get BlobGetter) (*Node, error) {
	if store == nil || doc == nil {
		return nil, errors.New("goproxyiroh: nil store or doc")
	}
	author, err := docs.GenerateAuthor()
	if err != nil {
		return nil, fmt.Errorf("goproxyiroh: generate author: %w", err)
	}
	return &Node{
		store:    store,
		doc:      doc,
		nsID:     ns.ID(),
		ns:       ns,
		canWrite: true,
		author:   author,
		get:      get,
		hints:    make(map[module.Version]Published),
	}, nil
}

// NewReadOnlyNode returns a mirror node that syncs and serves modules from
// namespace ns without write capability. Calling [Node.Publish] on a
// read-only node returns [ErrReadOnly].
func NewReadOnlyNode(store blobs.Store, doc *docs.MemoryStore, ns docs.NamespaceID, get BlobGetter) (*Node, error) {
	if store == nil || doc == nil {
		return nil, errors.New("goproxyiroh: nil store or doc")
	}
	return &Node{
		store: store,
		doc:   doc,
		nsID:  ns,
		get:   get,
		hints: make(map[module.Version]Published),
	}, nil
}

// NewSwarm returns a node that starts a new swarm: a freshly generated
// index namespace and an empty in-memory blob store and doc replica. Hand
// other gateways the [Node.Ticket] to join it.
func NewSwarm() (*Node, error) {
	store, err := blobs.NewMemStore()
	if err != nil {
		return nil, fmt.Errorf("goproxyiroh: new blob store: %w", err)
	}
	ns, err := docs.GenerateNamespaceSecret()
	if err != nil {
		return nil, fmt.Errorf("goproxyiroh: generate namespace: %w", err)
	}
	return NewNode(store, docs.NewMemoryStore(), ns, nil)
}

// Blobs returns the node's blob store, for serving with the iroh blobs
// protocol.
func (n *Node) Blobs() blobs.Store { return n.store }

// Doc returns the node's index replica, for serving and syncing with the
// iroh docs protocol.
func (n *Node) Doc() *docs.MemoryStore { return n.doc }

// Namespace returns the index namespace the swarm shares.
func (n *Node) Namespace() docs.NamespaceID { return n.nsID }

// ReadOnly reports whether the node lacks write capability to the index.
func (n *Node) ReadOnly() bool { return !n.canWrite }

// Ticket returns a doc ticket that lets another gateway join the swarm,
// listing addrs as sync peers. For a writable node the ticket carries the
// namespace secret so the joining peer can publish versions; for a read-only
// node it returns a read-only ticket (see [Node.ReadOnlyTicket]).
func (n *Node) Ticket(addrs []netaddr.EndpointAddr) docs.DocTicket {
	if !n.canWrite {
		return n.ReadOnlyTicket(addrs)
	}
	return docs.NewTicket(docs.NewWriteCapability(n.ns), addrs)
}

// ReadOnlyTicket returns a doc ticket carrying only the namespace ID,
// allowing another gateway to sync the index and fetch verified module blobs
// without gaining write capability to the index.
func (n *Node) ReadOnlyTicket(addrs []netaddr.EndpointAddr) docs.DocTicket {
	return docs.NewTicket(docs.NewReadCapability(n.nsID), addrs)
}

// Topic returns the gossip topic of the node's swarm.
func (n *Node) Topic() gossip.TopicID { return TopicID(n.nsID) }

// Publish stores the three files of mv as blobs, ties them together with a
// bundle blob, records the bundle in the index, and returns its hash.
// Publishing a version twice is harmless: the blobs are content-addressed
// and the index entry is rewritten with the same value.
// Calling Publish on a read-only node returns [ErrReadOnly].
func (n *Node) Publish(ctx context.Context, mv module.Version, files Files) (blobs.Hash, error) {
	if !n.canWrite {
		return blobs.Hash{}, fmt.Errorf("goproxyiroh: publish %s: %w", mv, ErrReadOnly)
	}
	if !indexable(mv) {
		return blobs.Hash{}, fmt.Errorf("goproxyiroh: publish %s: not a canonical module version", mv)
	}
	var bundle Bundle
	for _, which := range []File{Info, Mod, Zip} {
		data := files.File(which)
		if data == nil {
			return blobs.Hash{}, fmt.Errorf("goproxyiroh: publish %s: missing %s file", mv, which)
		}
		hash, err := n.write(ctx, data)
		if err != nil {
			return blobs.Hash{}, err
		}
		switch which {
		case Info:
			bundle.Info = hash
		case Mod:
			bundle.Mod = hash
		case Zip:
			bundle.Zip = hash
		}
	}
	hash, err := n.write(ctx, bundle.Bytes())
	if err != nil {
		return blobs.Hash{}, err
	}
	if err := indexPut(n.doc, n.ns, n.author, mv, hash); err != nil {
		return blobs.Hash{}, err
	}
	return hash, nil
}

// Bundle returns the bundle hash recorded for mv, from the index or, for a
// version announced on gossip but not yet synced, from an announcement.
func (n *Node) Bundle(mv module.Version) (blobs.Hash, bool) {
	if hash, ok := indexLookup(n.doc, n.nsID, mv); ok {
		return hash, true
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	hint, ok := n.hints[mv]
	return hint.Bundle, ok
}

// Provider returns the endpoint that announced mv, for callers that can
// resolve an endpoint id to an address.
func (n *Node) Provider(mv module.Version) (key.EndpointID, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	hint, ok := n.hints[mv]
	if !ok {
		return key.EndpointID{}, false
	}
	id, err := key.NewEndpointID(hint.From)
	return id, err == nil
}

// Versions returns every version of the module path recorded in the index
// replica, unsorted. Announced versions are not included: the index is
// authoritative for what the swarm holds, and an announcement only shortcuts
// the wait for the next sync.
func (n *Node) Versions(path string) []string {
	return indexVersions(n.doc, n.nsID, path)
}

// File returns one file of mv, fetching it from a peer and storing it
// locally when the node does not already hold it. It returns ErrNotFound
// when neither the index nor an announcement names a bundle for mv.
func (n *Node) File(ctx context.Context, mv module.Version, which File) ([]byte, error) {
	hash, ok := n.Bundle(mv)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, mv)
	}
	data, err := n.read(ctx, hash)
	if err != nil {
		return nil, err
	}
	bundle, err := ParseBundle(data)
	if err != nil {
		return nil, err
	}
	return n.read(ctx, bundle.Hash(which))
}

// Follow records the versions announced on topic until ctx is done, so that
// they can be fetched before the next index sync. It returns nil when ctx
// ends and an error when the topic does.
func (n *Node) Follow(ctx context.Context, topic *gossip.Topic) error {
	for event, err := range topic.Events() {
		if ctx.Err() != nil {
			return nil
		}
		if err != nil || event.Kind != gossip.Received {
			continue
		}
		published, ok := unmarshalPublished(event.Content)
		if !ok {
			continue
		}
		mv := module.Version{Path: published.Module, Version: published.Version}
		if !indexable(mv) {
			continue
		}
		n.mu.Lock()
		if _, ok := n.hints[mv]; !ok {
			n.hints[mv] = published
		}
		n.mu.Unlock()
	}
	return errors.New("goproxyiroh: gossip topic closed")
}

// read returns the content of hash from the local store, fetching it from a
// peer and storing it locally when it is missing. Fetching is what makes a
// gateway a mirror of everything it has served.
func (n *Node) read(ctx context.Context, hash blobs.Hash) ([]byte, error) {
	data, err := blobs.ReadBlob(ctx, n.store, hash)
	if err == nil {
		return data, nil
	}
	if !errors.Is(err, blobs.ErrBlobNotFound) || n.get == nil {
		return nil, fmt.Errorf("goproxyiroh: read blob %v: %w", hash, err)
	}
	data, err = n.get(ctx, hash)
	if err != nil {
		return nil, err
	}
	stored, err := n.write(ctx, data)
	if err != nil {
		return nil, err
	}
	if stored != hash {
		return nil, fmt.Errorf("goproxyiroh: fetched blob hashes to %v, want %v", stored, hash)
	}
	return data, nil
}

// write stores data in the node's blob store and returns its hash.
func (n *Node) write(ctx context.Context, data []byte) (blobs.Hash, error) {
	sink, ok := n.store.(blobs.Sink)
	if !ok {
		return blobs.Hash{}, fmt.Errorf("goproxyiroh: %w", blobs.ErrStoreReadOnly)
	}
	hash, err := blobs.WriteBlob(ctx, sink, data)
	if err != nil {
		return blobs.Hash{}, fmt.Errorf("goproxyiroh: write blob: %w", err)
	}
	return hash, nil
}
