package k8speers

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// DefaultInterval is the announce interval used when [Config.Interval] is zero.
const DefaultInterval = time.Second

// ErrRelay is returned by [Join] for an endpoint that advertises a relay.
var ErrRelay = errors.New("k8speers: endpoint advertises a relay")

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
	watchers map[chan []Member]struct{}
	closed   bool
}

type entry struct {
	addr netaddr.EndpointAddr
	at   int64     // sender's announce time, orders one sender's announcements
	seen time.Time // local receive time, drives expiry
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
	go m.run(runCtx)
	return m, nil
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
		if !isSeed && !m.heard(m.cfg.Seed.ID, now, ttl) && !now.Before(nextDial) {
			m.dialSeed(ctx)
			nextDial = now.Add(backoff)
			backoff = min(2*backoff, 4*m.cfg.Interval)
		}
		if isSeed || m.heard(m.cfg.Seed.ID, now, ttl) {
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
				m.joinPeer(ctx, addr)
			}
		case <-tick.C:
		}
	}
}

// heard reports whether id announced within ttl.
func (m *Members) heard(id key.EndpointID, now time.Time, ttl time.Duration) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[id]
	return ok && now.Sub(e.seen) <= ttl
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
	m.joinPeer(ctx, addr)
}

// joinPeer asks gossip to connect to addr without stalling the run loop: a
// dial to a member that has moved can take a full handshake timeout.
func (m *Members) joinPeer(ctx context.Context, addr netaddr.EndpointAddr) {
	go func() {
		ctx, cancel := context.WithTimeout(ctx, 4*m.cfg.Interval)
		defer cancel()
		_ = m.topic.JoinPeers(ctx, []netaddr.EndpointAddr{addr})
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

// handle applies one gossip event. It returns the address of a member that
// is new or has moved, for the caller to dial so the overlay does not depend
// on the seed alone.
func (m *Members) handle(ev gossip.Event) (netaddr.EndpointAddr, bool) {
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
	changed := !ok || !sameAddr(old.addr, addr)
	m.entries[id] = entry{addr: addr, at: a.At, seen: time.Now()}
	if changed {
		m.notifyLocked()
	}
	return addr, changed
}

func (m *Members) expire(now time.Time, ttl time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for id, e := range m.entries {
		if id != m.ep.ID() && now.Sub(e.seen) > ttl {
			delete(m.entries, id)
			changed = true
		}
	}
	if changed {
		m.notifyLocked()
	}
}

func (m *Members) listLocked() []Member {
	out := make([]Member, 0, len(m.entries))
	for id, e := range m.entries {
		out = append(out, Member{ID: id, Addr: e.addr})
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
