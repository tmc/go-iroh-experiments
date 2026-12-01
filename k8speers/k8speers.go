package k8speers

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"iter"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh/dns"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// DefaultInterval is the announce interval used when [Config.Interval] is zero.
const DefaultInterval = time.Second

// ErrRelay is returned by [Join] for an endpoint that advertises a relay.
var ErrRelay = errors.New("k8speers: endpoint advertises a relay")

// TransportConfig returns QUIC settings for members announcing every
// interval: connections send a keepalive a third of the way to an idle
// timeout of three intervals (at least one second), so a connection to a
// process that died without closing it is given up in about the time its
// member expires. Pass it to iroh.WithTransportConfig.
//
// With iroh's defaults such a connection lingers for 15 to 30 seconds, and
// gossip keeps sending on it: a member restarted with the same key, such as
// the seed, is not reached again until it times out.
func TransportConfig(interval time.Duration) *iroh.QUICTransportConfig {
	if interval <= 0 {
		interval = DefaultInterval
	}
	idle := max(3*interval, time.Second)
	return &iroh.QUICTransportConfig{KeepAlivePeriod: idle / 3, MaxIdleTimeout: idle}
}

// Resolver resolves the seed's DNS name. *net.Resolver implements it.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Seed names the process every other process bootstraps from: pod 0 of a
// StatefulSet behind a headless Service.
type Seed struct {
	Host string         // DNS name of the seed pod, e.g. peers-0.peers.ns.svc.cluster.local
	Port uint16         // iroh UDP port the seed binds
	ID   key.EndpointID // the seed's endpoint ID, the public half of its key
}

// Config configures [Join].
type Config struct {
	// Topic names the membership group. Processes on another topic are
	// never listed.
	Topic string

	// Seed is the bootstrap process. A process whose endpoint ID equals
	// Seed.ID is the seed and dials no one.
	Seed Seed

	// Gossip is the gossip instance for the endpoint. The caller serves its
	// Handler for gossip.ALPN.
	Gossip *gossip.Gossip

	// Lookup is the address-lookup services the endpoint was bound with
	// (iroh.WithAddressLookup). Join adds the membership to it, and gossip
	// dials members by endpoint ID alone, so a dial always uses a member's
	// latest announced address, and a member that has left or gone quiet
	// fails at once instead of waiting out a QUIC handshake timeout.
	Lookup *iroh.AddressLookupServices

	// Resolver resolves Seed.Host. Nil means net.DefaultResolver.
	Resolver Resolver

	// Interval is the announce period. Zero means DefaultInterval. Members
	// that have not announced within three intervals expire.
	Interval time.Duration
}

// Member is one listed process.
type Member struct {
	ID   key.EndpointID
	Addr netaddr.EndpointAddr
}

// Members is the live membership of a topic.
type Members struct {
	ep     *iroh.Endpoint
	cfg    Config
	topic  *gossip.Topic
	cancel context.CancelFunc
	done   chan struct{}

	mu       sync.Mutex
	entries  map[key.EndpointID]entry
	seedAddr netaddr.EndpointAddr // the seed's address from the last DNS lookup
	seedLeft netaddr.EndpointAddr // seedAddr when the seed last said it left
	watchers map[chan []Member]struct{}
	closed   bool
}

type entry struct {
	addr netaddr.EndpointAddr
	at   int64     // sender's announce time, orders one sender's announcements
	seen time.Time // local receive time, drives expiry
	down bool      // gossip lost the connection; not dialed until it announces again
	left bool      // the member said it is shutting down; not listed or dialed
}

// Join joins cfg.Topic using ep and returns its membership. It returns once
// subscribed; reaching the seed continues in the background.
func Join(ctx context.Context, ep *iroh.Endpoint, cfg Config) (*Members, error) {
	if ep == nil {
		return nil, errors.New("k8speers: nil endpoint")
	}
	if cfg.Gossip == nil {
		return nil, errors.New("k8speers: nil gossip")
	}
	if cfg.Lookup == nil {
		return nil, errors.New("k8speers: nil lookup")
	}
	if cfg.Topic == "" {
		return nil, errors.New("k8speers: empty topic")
	}
	if cfg.Seed.ID.IsZero() {
		return nil, errors.New("k8speers: zero seed id")
	}
	if cfg.Seed.ID != ep.ID() && (cfg.Seed.Host == "" || cfg.Seed.Port == 0) {
		return nil, errors.New("k8speers: seed host and port required")
	}
	if hasRelay(ep.Addr()) {
		return nil, ErrRelay
	}
	if cfg.Resolver == nil {
		cfg.Resolver = net.DefaultResolver
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	return join(ctx, ep, cfg)
}

func join(ctx context.Context, ep *iroh.Endpoint, cfg Config) (*Members, error) {
	topic, err := cfg.Gossip.Subscribe(ctx, topicID(cfg.Topic), nil)
	if err != nil {
		return nil, fmt.Errorf("k8speers: subscribe: %w", err)
	}
	runCtx, cancel := context.WithCancel(context.Background())
	m := &Members{
		ep:       ep,
		cfg:      cfg,
		topic:    topic,
		cancel:   cancel,
		done:     make(chan struct{}),
		entries:  map[key.EndpointID]entry{ep.ID(): {addr: ep.Addr(), seen: time.Now()}},
		watchers: make(map[chan []Member]struct{}),
	}
	cfg.Lookup.AddResolver(iroh.AddressResolverFunc(m.resolve))
	go m.run(runCtx)
	return m, nil
}

// resolve answers the endpoint's address lookups: a member's latest
// announced address, or the seed's DNS address until it announces. It
// answers nothing for a member that is unknown, expired or down, so a dial
// to it fails at once.
func (m *Members) resolve(ctx context.Context, id key.EndpointID) iter.Seq2[iroh.Item, error] {
	return func(yield func(iroh.Item, error) bool) {
		addr, ok := m.dialAddr(id)
		if !ok {
			return
		}
		info := dns.EndpointInfo{ID: id, Data: dns.NewEndpointData(addr.Addrs()...)}
		yield(iroh.NewItem(info, "k8speers", nil), nil)
	}
}

func (m *Members) dialAddr(id key.EndpointID) (netaddr.EndpointAddr, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed || id == m.ep.ID() {
		return netaddr.EndpointAddr{}, false
	}
	if e, ok := m.entries[id]; ok && !e.down && !e.addr.IsEmpty() {
		return e.addr, true
	}
	// A seed not heard from is dialed where DNS last said it is: that is how
	// a seed restarted at a new pod IP is found again. A seed that said it
	// left is not dialed at the same address until it would have expired:
	// DNS goes on naming a pod for a while after its process exits.
	if id == m.cfg.Seed.ID && !m.seedAddr.IsEmpty() {
		if e, ok := m.entries[id]; ok && e.left && sameAddr(m.seedAddr, m.seedLeft) && time.Since(e.seen) <= 3*m.cfg.Interval {
			return netaddr.EndpointAddr{}, false
		}
		return m.seedAddr, true
	}
	return netaddr.EndpointAddr{}, false
}

// List returns the current members, including this process, sorted by ID.
func (m *Members) List() []Member {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listLocked()
}

// Watch returns a channel that receives the membership now and after every
// change. A slow reader sees only the latest snapshot. The channel closes
// when ctx is done or m is closed.
func (m *Members) Watch(ctx context.Context) <-chan []Member {
	c := make(chan []Member, 1)
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		close(c)
		return c
	}
	m.watchers[c] = struct{}{}
	c <- m.listLocked()
	m.mu.Unlock()
	go func() {
		select {
		case <-ctx.Done():
		case <-m.done:
		}
		m.mu.Lock()
		if _, ok := m.watchers[c]; ok {
			delete(m.watchers, c)
			close(c)
		}
		m.mu.Unlock()
	}()
	return c
}

// Close leaves the topic.
func (m *Members) Close() error {
	m.cancel()
	<-m.done
	return nil
}

func (m *Members) run(ctx context.Context) {
	defer func() {
		m.leave()
		_ = m.topic.Close()
		m.mu.Lock()
		m.closed = true
		for c := range m.watchers {
			close(c)
		}
		clear(m.watchers)
		m.mu.Unlock()
		close(m.done)
	}()

	events := make(chan gossip.Event)
	go func() {
		defer close(events)
		for ev, err := range m.topic.Events() {
			if err != nil {
				return
			}
			select {
			case events <- ev:
			case <-ctx.Done():
				return
			}
		}
	}()

	isSeed := m.cfg.Seed.ID == m.ep.ID()
	ttl := 3 * m.cfg.Interval
	backoff := m.cfg.Interval / 4
	nextDial := time.Now()
	tick := time.NewTicker(m.cfg.Interval / 4)
	defer tick.Stop()
	lastAnnounce := time.Time{}
	for {
		now := time.Now()
		need := needSeed(isSeed, m.heard(m.cfg.Seed.ID, now, ttl), len(m.topic.Neighbors()))
		if need && !now.Before(nextDial) {
			m.dialSeed(ctx)
			nextDial = now.Add(backoff)
			backoff = min(2*backoff, 4*m.cfg.Interval)
		}
		if !need {
			backoff = m.cfg.Interval / 4
		}
		if now.Sub(lastAnnounce) >= m.cfg.Interval {
			m.announce(ctx)
			lastAnnounce = now
		}
		m.expire(now, ttl)

		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				return
			}
			if addr, ok := m.handle(ev); ok && !addr.IsEmpty() {
				m.joinPeer(ctx, addr.ID)
			}
		case <-tick.C:
		}
	}
}

// needSeed reports whether a process should dial the seed: it is not the
// seed, and either it has not heard the seed recently or it has no gossip
// neighbors. Hearing the seed is not enough: after a restart with the same
// key, the seed can go on sending to this process over a view that predates
// the restart while this process's own Join was never accepted, leaving it
// with no neighbors and its announcements unheard.
func needSeed(isSeed, heardSeed bool, neighbors int) bool {
	return !isSeed && (!heardSeed || neighbors == 0)
}

// heard reports whether id announced within ttl.
func (m *Members) heard(id key.EndpointID, now time.Time, ttl time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	return ok && !e.left && now.Sub(e.seen) <= ttl
}

// dialSeed resolves the seed's name and asks gossip to connect to it.
func (m *Members) dialSeed(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Interval)
	defer cancel()
	ips, err := m.cfg.Resolver.LookupNetIP(ctx, "ip", m.cfg.Seed.Host)
	if err != nil || len(ips) == 0 {
		return
	}
	addr := netaddr.NewEndpointAddr(m.cfg.Seed.ID)
	for _, ip := range ips {
		addr = addr.WithIP(netip.AddrPortFrom(ip.Unmap(), m.cfg.Seed.Port))
	}
	m.mu.Lock()
	m.seedAddr = addr
	m.mu.Unlock()
	m.joinPeer(ctx, m.cfg.Seed.ID)
}

// joinPeer asks gossip to connect to id. Gossip is given the ID alone, never
// an address: it keeps the addresses it is given and would go on dialing an
// old one after the member moved. Without one it asks the endpoint's lookup,
// which is [Members.resolve].
func (m *Members) joinPeer(ctx context.Context, id key.EndpointID) {
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 4*m.cfg.Interval)
		defer cancel()
		_ = m.topic.JoinPeers(ctx, []netaddr.EndpointAddr{netaddr.NewEndpointAddr(id)})
	}()
}

func (m *Members) announce(ctx context.Context) {
	addr := m.ep.Addr()
	a := newAnnouncement(m.cfg.Topic, m.ep.SecretKey(), addr, time.Now())
	b, err := a.marshal()
	if err != nil {
		return
	}
	m.mu.Lock()
	m.entries[m.ep.ID()] = entry{addr: addr, at: a.At, seen: time.Now()}
	m.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Interval)
	defer cancel()
	_ = m.topic.Broadcast(ctx, b)
}

// leave tells the topic this process is shutting down, so members stop
// listing and dialing it now rather than when it expires. A dial to a process
// that has exited waits out the QUIC handshake timeout.
func (m *Members) leave() {
	b, err := newLeave(m.cfg.Topic, m.ep.SecretKey(), time.Now()).marshal()
	if err != nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), m.cfg.Interval)
	defer cancel()
	_ = m.topic.Broadcast(ctx, b)
}

// handle applies one gossip event. It returns the address of a member that
// is new or has moved, for the caller to dial so the overlay does not depend
// on the seed alone.
func (m *Members) handle(ev gossip.Event) (netaddr.EndpointAddr, bool) {
	if ev.Kind == gossip.NeighborDown {
		m.markDown(ev.Peer)
		return netaddr.EndpointAddr{}, false
	}
	if ev.Kind != gossip.Received {
		return netaddr.EndpointAddr{}, false
	}
	a, err := parseAnnouncement(ev.Content)
	if err != nil {
		return netaddr.EndpointAddr{}, false
	}
	id, addr, err := a.verify(m.cfg.Topic)
	if err != nil || id == m.ep.ID() {
		return netaddr.EndpointAddr{}, false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	old, ok := m.entries[id]
	if ok && a.At < old.at {
		return netaddr.EndpointAddr{}, false
	}
	if a.Leave {
		m.entries[id] = entry{at: a.At, seen: time.Now(), down: true, left: true}
		if id == m.cfg.Seed.ID {
			m.seedLeft = m.seedAddr
		}
		if ok && !old.left {
			m.notifyLocked()
		}
		return netaddr.EndpointAddr{}, false
	}
	changed := !ok || old.down || !sameAddr(old.addr, addr)
	m.entries[id] = entry{addr: addr, at: a.At, seen: time.Now()}
	if changed {
		m.notifyLocked()
	}
	return addr, changed
}

// markDown stops dialing id until it announces again. It stays listed until
// it expires: a member whose connection dropped may still be running.
func (m *Members) markDown(id key.EndpointID) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[id]; ok && id != m.ep.ID() {
		e.down = true
		m.entries[id] = e
	}
}

func (m *Members) expire(now time.Time, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for id, e := range m.entries {
		if id != m.ep.ID() && now.Sub(e.seen) > ttl {
			delete(m.entries, id)
			changed = changed || !e.left
		}
	}
	if changed {
		m.notifyLocked()
	}
}

func (m *Members) listLocked() []Member {
	out := make([]Member, 0, len(m.entries))
	for id, e := range m.entries {
		if !e.left {
			out = append(out, Member{ID: id, Addr: e.addr})
		}
	}
	slices.SortFunc(out, func(a, b Member) int { return a.ID.Compare(b.ID) })
	return out
}

func (m *Members) notifyLocked() {
	snap := m.listLocked()
	for c := range m.watchers {
		select {
		case <-c:
		default:
		}
		c <- snap
	}
}

// hasRelay reports whether addr includes a relay path.
func hasRelay(addr netaddr.EndpointAddr) bool {
	return len(addr.RelayURLs()) > 0
}

func topicID(name string) gossip.TopicID {
	return gossip.TopicID(sha256.Sum256([]byte("k8speers/1:" + name)))
}

func sameAddr(a, b netaddr.EndpointAddr) bool {
	return a.String() == b.String()
}
