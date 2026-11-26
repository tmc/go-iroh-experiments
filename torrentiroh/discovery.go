package torrentiroh

import (
	"context"
	"fmt"
	"iter"
	"slices"
	"sync"

	"github.com/tmc/go-iroh-experiments/contentdiscovery"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// A Discovery finds peers for a torrent and announces local availability.
//
// A Discovery is a hint source, never an authority. A peer it names may be
// unreachable, may hold nothing, or may lie about what it holds; a peer it
// omits may still be reachable through another configured source. Errors from
// one source never suppress another.
type Discovery interface {
	// Announce advertises that this endpoint holds some (complete false) or
	// all (complete true) of the manifest's pieces.
	Announce(ctx context.Context, manifest blobs.Hash, complete bool) error

	// Find yields candidate providers for manifest. With partial true,
	// peers holding only some pieces are included. The sequence yields a
	// zero address with a non-nil error for a source that failed, and
	// continues with the remaining sources.
	Find(ctx context.Context, manifest blobs.Hash, partial bool) iter.Seq2[netaddr.EndpointAddr, error]
}

// A Dialer opens authenticated streams to a peer. It exists so a client can be
// driven by an in-process transport in tests and by an iroh endpoint in
// production.
type Dialer interface {
	// Dial connects to addr for the named ALPN.
	Dial(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (Conn, error)
}

// A Conn is one authenticated connection to a peer.
type Conn interface {
	// OpenStream opens a new bidirectional stream.
	OpenStream(ctx context.Context) (blobs.BidiStream, error)
	// Close closes the connection and every stream on it.
	Close() error
}

// EndpointDialer returns a Dialer backed by an iroh endpoint.
func EndpointDialer(ep *iroh.Endpoint) Dialer { return endpointDialer{ep: ep} }

type endpointDialer struct{ ep *iroh.Endpoint }

func (d endpointDialer) Dial(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (Conn, error) {
	conn, err := d.ep.Connect(ctx, addr, alpn)
	if err != nil {
		return nil, fmt.Errorf("torrentiroh: dial %v: %w", addr.ID.Short(), err)
	}
	return irohConn{conn: conn}, nil
}

type irohConn struct{ conn *iroh.Conn }

func (c irohConn) OpenStream(ctx context.Context) (blobs.BidiStream, error) {
	return c.conn.OpenStreamSync(ctx)
}

func (c irohConn) Close() error { return c.conn.CloseWithError(0, "") }

// A TrackerDiscovery finds peers through iroh content trackers.
//
// A tracker learns only that an endpoint claims some or all of a manifest; it
// never receives a bitfield. Trackers are queried independently and their
// results are unioned and deduplicated by endpoint key, so one tracker cannot
// suppress another's peers, and a tracker error is reported without hiding the
// peers other trackers named.
type TrackerDiscovery struct {
	ep     *iroh.Endpoint
	client *contentdiscovery.Client

	mu       sync.Mutex
	trackers []netaddr.EndpointAddr

	// Locate turns an endpoint key from a tracker into a dialable address.
	// A tracker answers with keys, not addresses, so reaching a peer needs
	// an address source: an iroh discovery service in production, a static
	// book in a test. When Locate is nil or reports false the bare key is
	// used, which works only where the endpoint can resolve it itself.
	Locate func(key.EndpointID) (netaddr.EndpointAddr, bool)
}

// NewTrackerDiscovery returns a Discovery that announces to and queries every
// tracker in trackers. It does not dial until Announce or Find is called.
func NewTrackerDiscovery(ep *iroh.Endpoint, trackers []netaddr.EndpointAddr) *TrackerDiscovery {
	return &TrackerDiscovery{
		ep:       ep,
		client:   contentdiscovery.NewClient(ep),
		trackers: slices.Clone(trackers),
	}
}

// Announce advertises local availability to every tracker. Announcements
// expire at the tracker; see [Policy.AnnounceInterval] for the refresh period.
func (d *TrackerDiscovery) Announce(ctx context.Context, manifest blobs.Hash, complete bool) error {
	kind := contentdiscovery.AnnouncePartial
	if complete {
		kind = contentdiscovery.AnnounceComplete
	}
	trackers := d.list()
	var errs []error
	for _, tracker := range trackers {
		if err := d.client.Announce(ctx, tracker, d.ep.SecretKey(), blobs.RawHash(manifest), kind); err != nil {
			errs = append(errs, fmt.Errorf("torrentiroh: announce to %v: %w", tracker.ID.Short(), err))
		}
	}
	if len(errs) == len(trackers) && len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// Find yields every peer any tracker names, deduplicated by endpoint key and
// excluding this endpoint.
func (d *TrackerDiscovery) Find(ctx context.Context, manifest blobs.Hash, partial bool) iter.Seq2[netaddr.EndpointAddr, error] {
	return func(yield func(netaddr.EndpointAddr, error) bool) {
		flags := contentdiscovery.QueryFlags{Complete: !partial}
		seen := map[key.EndpointID]bool{d.ep.ID(): true}
		for _, tracker := range d.list() {
			hosts, err := d.client.Query(ctx, tracker, blobs.RawHash(manifest), flags)
			if err != nil {
				if !yield(netaddr.EndpointAddr{}, fmt.Errorf("torrentiroh: query %v: %w", tracker.ID.Short(), err)) {
					return
				}
				continue
			}
			for _, host := range hosts {
				// A tracker's signature covers who announced, not whether
				// the claim is true. An unsigned or forged entry is
				// dropped here; a truthfully signed lie is dropped later
				// by the piece hash.
				if !contentdiscovery.VerifySignedAnnounce(host) {
					continue
				}
				id := host.Announce.Host
				if seen[id] {
					continue
				}
				seen[id] = true
				addr := netaddr.NewEndpointAddr(id)
				if d.Locate != nil {
					if located, ok := d.Locate(id); ok && located.ID == id {
						addr = located
					}
				}
				if !yield(addr, nil) {
					return
				}
			}
		}
	}
}

// A TrackerAdder learns extra trackers at run time, normally the untrusted
// hints a magnet carried. Added trackers join the configured set; they never
// replace it, so a magnet cannot steer a client away from its own trackers.
type TrackerAdder interface {
	AddTrackers(trackers ...netaddr.EndpointAddr)
}

// AddTrackers adds trackers not already configured, deduplicating by endpoint
// key.
func (d *TrackerDiscovery) AddTrackers(trackers ...netaddr.EndpointAddr) {
	d.mu.Lock()
	defer d.mu.Unlock()
	have := make(map[key.EndpointID]bool, len(d.trackers))
	for _, t := range d.trackers {
		have[t.ID] = true
	}
	for _, t := range trackers {
		if have[t.ID] {
			continue
		}
		have[t.ID] = true
		d.trackers = append(d.trackers, t)
	}
}

// list returns a snapshot of the configured trackers.
func (d *TrackerDiscovery) list() []netaddr.EndpointAddr {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.trackers)
}

// AddTrackers forwards to every source that accepts trackers.
func (m MultiDiscovery) AddTrackers(trackers ...netaddr.EndpointAddr) {
	for _, d := range m {
		if adder, ok := d.(TrackerAdder); ok {
			adder.AddTrackers(trackers...)
		}
	}
}

// StaticDiscovery is a Discovery over a fixed peer list. It is the
// configuration-only path: useful for a private swarm with known peers, for
// the addresses a magnet carried, and in tests.
type StaticDiscovery struct {
	Peers []netaddr.EndpointAddr
}

// Announce reports success without contacting anything: a static peer list has
// nowhere to announce to.
func (s *StaticDiscovery) Announce(context.Context, blobs.Hash, bool) error { return nil }

// Find yields the configured peers.
func (s *StaticDiscovery) Find(context.Context, blobs.Hash, bool) iter.Seq2[netaddr.EndpointAddr, error] {
	return func(yield func(netaddr.EndpointAddr, error) bool) {
		for _, p := range s.Peers {
			if !yield(p, nil) {
				return
			}
		}
	}
}

// MultiDiscovery unions several sources. A failing source reports its error
// and does not stop the others.
type MultiDiscovery []Discovery

// Announce announces to every source, reporting the first error only when
// every source failed.
func (m MultiDiscovery) Announce(ctx context.Context, manifest blobs.Hash, complete bool) error {
	var first error
	failed := 0
	for _, d := range m {
		if err := d.Announce(ctx, manifest, complete); err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	if failed == len(m) {
		return first
	}
	return nil
}

// Find yields the union of every source, deduplicated by endpoint key.
//
// A key seen only without addresses is yielded again when a later source
// supplies addresses for it: a tracker answers with keys, so the source that
// names a peer is often not the source that can say where it is, and dropping
// the second answer would leave the peer undialable.
func (m MultiDiscovery) Find(ctx context.Context, manifest blobs.Hash, partial bool) iter.Seq2[netaddr.EndpointAddr, error] {
	return func(yield func(netaddr.EndpointAddr, error) bool) {
		located := make(map[key.EndpointID]bool)
		for _, d := range m {
			for addr, err := range d.Find(ctx, manifest, partial) {
				if err != nil {
					if !yield(netaddr.EndpointAddr{}, err) {
						return
					}
					continue
				}
				if located[addr.ID] {
					continue
				}
				if _, seen := located[addr.ID]; seen && addr.IsEmpty() {
					continue
				}
				located[addr.ID] = !addr.IsEmpty()
				if !yield(addr, nil) {
					return
				}
			}
		}
	}
}
