package k8speers

import (
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const (
	testInterval = 100 * time.Millisecond
	seedHost     = "peers-0.peers.test.svc.cluster.local"
)

// fakeResolver maps the seed host to loopback, or to nothing while the seed
// is "down".
type fakeResolver struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{addrs: map[string][]netip.Addr{seedHost: {netip.IPv6Loopback()}}}
}

func (r *fakeResolver) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.addrs[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return slices.Clone(a), nil
}

type node struct {
	sk     key.SecretKey
	lookup *iroh.AddressLookupServices
	ep     *iroh.Endpoint
	g      *gossip.Gossip
	router *iroh.Router
	m      *Members
}

// startNode binds an endpoint with sk on [::1]:port (0 picks one).
func startNode(t testing.TB, ctx context.Context, sk key.SecretKey, port uint16) *node {
	t.Helper()
	lookup := &iroh.AddressLookupServices{}
	ep, err := iroh.Bind(ctx, iroh.WithSecretKey(sk), iroh.WithAddressLookup(lookup), iroh.WithTransportConfig(TransportConfig(testInterval)), iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), port)))
	if err != nil {
		t.Fatalf("bind: %v", err)
	}
	g := gossip.NewGossip(ep)
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: g.Handler()}, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		t.Fatalf("router: %v", err)
	}
	return &node{sk: sk, lookup: lookup, ep: ep, g: g, router: router}
}

func (n *node) join(t testing.TB, ctx context.Context, topic string, seed Seed, r Resolver) {
	t.Helper()
	m, err := Join(ctx, n.ep, Config{Topic: topic, Seed: seed, Gossip: n.g, Lookup: n.lookup, Resolver: r, Interval: testInterval})
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	n.m = m
}

func (n *node) stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n.m != nil {
		_ = n.m.Close()
	}
	_ = n.router.Shutdown(ctx)
	n.g.Shutdown(ctx)
	_ = n.ep.Shutdown(ctx)
}

// kill stops n without the leave announcement a clean shutdown sends, as a
// process that is killed or loses its node: the endpoint goes first, so the
// leave has nowhere to go.
func (n *node) kill() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = n.router.Shutdown(ctx)
	n.g.Shutdown(ctx)
	_ = n.ep.Shutdown(ctx)
	if n.m != nil {
		_ = n.m.Close()
	}
}

func newKey(t testing.TB) key.SecretKey {
	t.Helper()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

func ids(ms []Member) []string {
	out := make([]string, len(ms))
	for i, m := range ms {
		out[i] = m.ID.Short()
	}
	return out
}

func idSet(nodes ...*node) []string {
	var out []key.EndpointID
	for _, n := range nodes {
		out = append(out, n.ep.ID())
	}
	slices.SortFunc(out, func(a, b key.EndpointID) int { return a.Compare(b) })
	s := make([]string, len(out))
	for i, id := range out {
		s[i] = id.Short()
	}
	return s
}

// waitListed waits until every node in at lists exactly want.
func waitListed(t testing.TB, ctx context.Context, want []string, at ...*node) {
	t.Helper()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		ok := true
		for _, n := range at {
			if !slices.Equal(ids(n.m.List()), want) {
				ok = false
				break
			}
		}
		if ok {
			return
		}
		select {
		case <-ctx.Done():
			for i, n := range at {
				t.Logf("node %d (%s) lists %v", i, n.ep.ID().Short(), ids(n.m.List()))
			}
			t.Fatalf("want %v at every node: %v", want, ctx.Err())
		case <-tick.C:
		}
	}
}

// cluster starts a seed and n peers on topic and returns them, seed first.
func cluster(t *testing.T, ctx context.Context, n int, r Resolver) []*node {
	t.Helper()
	seed := startNode(t, ctx, newKey(t), 0)
	s := Seed{Host: seedHost, Port: seed.ep.LocalAddr().Port(), ID: seed.ep.ID()}
	seed.join(t, ctx, "workers", s, r)
	nodes := []*node{seed}
	for range n {
		p := startNode(t, ctx, newKey(t), 0)
		p.join(t, ctx, "workers", s, r)
		nodes = append(nodes, p)
	}
	t.Cleanup(func() {
		for _, n := range nodes {
			n.stop()
		}
	})
	return nodes
}

func seedOf(n *node) Seed {
	return Seed{Host: seedHost, Port: n.ep.LocalAddr().Port(), ID: n.ep.ID()}
}

func TestConverge(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 4, newFakeResolver())
	waitListed(t, ctx, idSet(nodes...), nodes...)
}

func TestLateJoiner(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := newFakeResolver()
	nodes := cluster(t, ctx, 3, r)
	waitListed(t, ctx, idSet(nodes...), nodes...)

	late := startNode(t, ctx, newKey(t), 0)
	defer late.stop()
	late.join(t, ctx, "workers", seedOf(nodes[0]), r)
	all := append(slices.Clone(nodes), late)
	waitListed(t, ctx, idSet(all...), all...)
}

func TestSeedDownAtStart(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := newFakeResolver()

	// Learn a port for the seed, then take it down before anyone joins.
	sk := newKey(t)
	seed := startNode(t, ctx, sk, 0)
	s := seedOf(seed)
	seed.stop()

	var peers []*node
	for range 3 {
		p := startNode(t, ctx, newKey(t), 0)
		defer p.stop()
		p.join(t, ctx, "workers", s, r)
		peers = append(peers, p)
	}
	time.Sleep(5 * testInterval) // peers retry against a seed that is not there

	seed = startNode(t, ctx, sk, s.Port)
	defer seed.stop()
	seed.join(t, ctx, "workers", s, r)
	all := append(peers, seed)
	waitListed(t, ctx, idSet(all...), all...)
}

func TestSeedRestart(t *testing.T) {
	tests := []struct {
		name string
		stop func(*node)
	}{
		{"leave", (*node).stop},
		{"no leave", (*node).kill},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			r := newFakeResolver()
			nodes := cluster(t, ctx, 3, r)
			waitListed(t, ctx, idSet(nodes...), nodes...)

			seed, peers := nodes[0], nodes[1:]
			s := seedOf(seed)
			tt.stop(seed)

			// While the seed is down the others still list each other,
			// and the seed drops out of their lists.
			waitListed(t, ctx, idSet(peers...), peers...)

			// The seed comes back with the same key and rejoins everyone.
			back := startNode(t, ctx, seed.sk, s.Port)
			defer back.stop()
			back.join(t, ctx, "workers", s, r)
			all := append(slices.Clone(peers), back)
			// The rejoin is bounded by the dead connection's idle timeout
			// (TransportConfig), not by iroh's 15-30s default.
			rctx, rcancel := context.WithTimeout(ctx, 5*time.Second)
			defer rcancel()
			waitListed(t, rctx, idSet(all...), all...)
		})
	}
}

func TestPeerAddressChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := newFakeResolver()
	nodes := cluster(t, ctx, 3, r)
	waitListed(t, ctx, idSet(nodes...), nodes...)

	// The member is killed and comes back at a new address without having
	// said it left, so the others see the address change on a live entry.
	moved := nodes[3]
	oldPort := moved.ep.LocalAddr().Port()
	moved.kill()
	again := startNode(t, ctx, moved.sk, 0)
	defer again.stop()
	again.join(t, ctx, "workers", seedOf(nodes[0]), r)
	newPort := again.ep.LocalAddr().Port()
	if newPort == oldPort {
		t.Skip("rebind reused the old port")
	}

	want := netip.AddrPortFrom(netip.IPv6Loopback(), newPort)
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for _, n := range nodes[:3] {
		for {
			if addrOf(n.m.List(), again.ep.ID()) == want {
				break
			}
			select {
			case <-ctx.Done():
				for _, x := range append(slices.Clone(nodes[:3]), again) {
					t.Logf("%s neighbors %v", x.ep.ID().Short(), x.m.topic.Neighbors())
				}
				t.Fatalf("%s lists %s at %v, want %v", n.ep.ID().Short(), again.ep.ID().Short(), addrOf(n.m.List(), again.ep.ID()), want)
			case <-tick.C:
			}
		}
	}
}

func addrOf(ms []Member, id key.EndpointID) netip.AddrPort {
	for _, m := range ms {
		if m.ID == id {
			if a := m.Addr.IPAddrs(); len(a) > 0 {
				return a[0]
			}
		}
	}
	return netip.AddrPort{}
}

func TestWrongTopicOrSeedNotListed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	r := newFakeResolver()
	nodes := cluster(t, ctx, 2, r)
	waitListed(t, ctx, idSet(nodes...), nodes...)
	s := seedOf(nodes[0])

	other := startNode(t, ctx, newKey(t), 0)
	defer other.stop()
	other.join(t, ctx, "other", s, r)

	wrong := s
	wrong.ID = newKey(t).Public().EndpointID()
	stranger := startNode(t, ctx, newKey(t), 0)
	defer stranger.stop()
	stranger.join(t, ctx, "workers", wrong, r)

	time.Sleep(10 * testInterval)
	want := idSet(nodes...)
	for _, n := range nodes {
		if got := ids(n.m.List()); !slices.Equal(got, want) {
			t.Errorf("%s lists %v, want %v", n.ep.ID().Short(), got, want)
		}
	}
	if got := ids(stranger.m.List()); len(got) != 1 {
		t.Errorf("process with the wrong seed id lists %v, want only itself", got)
	}
}

// TestHandleRefuses feeds announcements straight to a member.
func TestHandleRefuses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 0, newFakeResolver())
	m := nodes[0].m

	victim := newKey(t)
	forger := newKey(t)
	addr := netaddr.NewEndpointAddr(victim.Public().EndpointID()).WithIP(netip.MustParseAddrPort("[::1]:9"))

	forged := newAnnouncement("workers", forger, addr, time.Now())
	forged.ID = victim.Public().EndpointID().String() // names the victim, signed by the forger
	otherTopic := newAnnouncement("other", victim, addr, time.Now())

	tests := []struct {
		name string
		a    announcement
	}{
		{"forged signature", forged},
		{"other topic", otherTopic},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := tt.a.marshal()
			if err != nil {
				t.Fatal(err)
			}
			_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
			for _, mem := range m.List() {
				if mem.ID == victim.Public().EndpointID() {
					t.Fatalf("listed %s from a %s announcement", mem.ID.Short(), tt.name)
				}
			}
		})
	}

	good := newAnnouncement("workers", victim, addr, time.Now())
	b, _ := good.marshal()
	_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
	if addrOf(m.List(), victim.Public().EndpointID()) != netip.MustParseAddrPort("[::1]:9") {
		t.Fatalf("a valid announcement was not listed: %v", ids(m.List()))
	}
}

func TestWatch(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r := newFakeResolver()
	nodes := cluster(t, ctx, 0, r)
	w := nodes[0].m.Watch(ctx)
	if first := <-w; len(first) != 1 {
		t.Fatalf("first snapshot %v, want only the seed", ids(first))
	}
	p := startNode(t, ctx, newKey(t), 0)
	defer p.stop()
	p.join(t, ctx, "workers", seedOf(nodes[0]), r)
	for {
		select {
		case snap := <-w:
			if len(snap) == 2 {
				return
			}
		case <-ctx.Done():
			t.Fatal("watch never saw the second member")
		}
	}
}

func TestHasRelay(t *testing.T) {
	id := newKey(t).Public().EndpointID()
	u, err := netaddr.ParseRelayURL("https://relay.example.com")
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		addr netaddr.EndpointAddr
		want bool
	}{
		{"direct", netaddr.NewEndpointAddr(id).WithIP(netip.MustParseAddrPort("[::1]:7400")), false},
		{"relay", netaddr.NewEndpointAddr(id).WithRelayURL(u), true},
	}
	for _, tt := range tests {
		if got := hasRelay(tt.addr); got != tt.want {
			t.Errorf("%s: hasRelay = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestJoinValidates(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	n := startNode(t, ctx, newKey(t), 0)
	defer n.stop()
	seed := Seed{Host: seedHost, Port: 7400, ID: newKey(t).Public().EndpointID()}
	tests := []struct {
		name string
		cfg  Config
	}{
		{"no gossip", Config{Topic: "w", Seed: seed, Lookup: n.lookup}},
		{"no lookup", Config{Topic: "w", Seed: seed, Gossip: n.g}},
		{"no topic", Config{Seed: seed, Gossip: n.g, Lookup: n.lookup}},
		{"no seed id", Config{Topic: "w", Seed: Seed{Host: seedHost, Port: 7400}, Gossip: n.g, Lookup: n.lookup}},
		{"no seed host", Config{Topic: "w", Seed: Seed{Port: 7400, ID: seed.ID}, Gossip: n.g, Lookup: n.lookup}},
	}
	for _, tt := range tests {
		if _, err := Join(ctx, n.ep, tt.cfg); err == nil {
			t.Errorf("%s: Join succeeded", tt.name)
		}
	}
}

func TestReadKeyFile(t *testing.T) {
	sk := newKey(t)
	seed := sk.Bytes()
	hexKey := hex.EncodeToString(seed[:])

	dir := t.TempDir()
	tests := []struct {
		name    string
		mode    os.FileMode
		wantErr bool
	}{
		{"owner only", 0o400, false},
		{"group via fsGroup", 0o440, false},
		{"other readable", 0o444, true},
	}
	for _, tt := range tests {
		p := filepath.Join(dir, tt.name)
		if err := os.WriteFile(p, []byte(hexKey+"\n"), tt.mode); err != nil {
			t.Fatal(err)
		}
		got, err := ReadKeyFile(p)
		if (err != nil) != tt.wantErr {
			t.Errorf("%s: err = %v, wantErr %v", tt.name, err, tt.wantErr)
			continue
		}
		if err == nil && got.Public() != sk.Public() {
			t.Errorf("%s: read a different key", tt.name)
		}
	}
}

// TestHandleOrdering checks that an older announcement, delivered late, does
// not move a member back to an address it has left.
func TestHandleOrdering(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 0, newFakeResolver())
	m := nodes[0].m

	sk := newKey(t)
	id := sk.Public().EndpointID()
	oldAddr := netip.MustParseAddrPort("[::1]:9")
	newAddr := netip.MustParseAddrPort("[::1]:10")
	now := time.Now()
	older := newAnnouncement("workers", sk, netaddr.NewEndpointAddr(id).WithIP(oldAddr), now)
	newer := newAnnouncement("workers", sk, netaddr.NewEndpointAddr(id).WithIP(newAddr), now.Add(time.Second))
	for _, a := range []announcement{newer, older} {
		b, err := a.marshal()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
	}
	if got := addrOf(m.List(), id); got != newAddr {
		t.Fatalf("member at %v after a late older announcement, want %v", got, newAddr)
	}
}

// TestTopicID checks that groups with different names use different gossip
// topics, so they do not even share an overlay.
func TestTopicID(t *testing.T) {
	tests := []struct {
		a, b string
		same bool
	}{
		{"workers", "workers", true},
		{"workers", "other", false},
		{"workers", "Workers", false},
	}
	for _, tt := range tests {
		if got := topicID(tt.a) == topicID(tt.b); got != tt.same {
			t.Errorf("topicID(%q) == topicID(%q) is %v, want %v", tt.a, tt.b, got, tt.same)
		}
	}
}

// TestLeave checks that a member that shuts down is dropped at once, well
// before it would expire, and is no longer dialed.
func TestLeave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r := newFakeResolver()
	const interval = 2 * time.Second // expiry after 6s
	join := func(n *node, s Seed) {
		m, err := Join(ctx, n.ep, Config{Topic: "workers", Seed: s, Gossip: n.g, Lookup: n.lookup, Resolver: r, Interval: interval})
		if err != nil {
			t.Fatal(err)
		}
		n.m = m
	}
	seed := startNode(t, ctx, newKey(t), 0)
	defer seed.stop()
	join(seed, seedOf(seed))
	var peers []*node
	for range 2 {
		p := startNode(t, ctx, newKey(t), 0)
		defer p.stop()
		join(p, seedOf(seed))
		peers = append(peers, p)
	}
	all := append([]*node{seed}, peers...)
	waitListed(t, ctx, idSet(all...), all...)

	gone := peers[1]
	goneID := gone.ep.ID()
	start := time.Now()
	gone.stop()
	stay := []*node{seed, peers[0]}
	waitListed(t, ctx, idSet(stay...), stay...)
	if d := time.Since(start); d >= interval {
		t.Errorf("leaver dropped after %v, want well under the %v expiry", d, 3*interval)
	}
	for _, n := range stay {
		if _, ok := n.m.dialAddr(goneID); ok {
			t.Errorf("%s still dials the leaver", n.ep.ID().Short())
		}
	}
}

// TestHandleLeave checks a leave against ordering: it hides the member, and a
// newer announcement (the member restarted) brings it back.
func TestHandleLeave(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 0, newFakeResolver())
	m := nodes[0].m
	sk := newKey(t)
	id := sk.Public().EndpointID()
	addr := netaddr.NewEndpointAddr(id).WithIP(netip.MustParseAddrPort("[::1]:9"))
	now := time.Now()
	feed := func(a announcement) {
		b, err := a.marshal()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
	}
	listed := func() bool { return addrOf(m.List(), id).IsValid() }

	feed(newAnnouncement("workers", sk, addr, now))
	if !listed() {
		t.Fatal("member not listed")
	}
	feed(newLeave("workers", sk, now.Add(time.Second)))
	if listed() {
		t.Fatal("member listed after it left")
	}
	if _, ok := m.dialAddr(id); ok {
		t.Fatal("member dialable after it left")
	}
	feed(newAnnouncement("workers", sk, addr, now.Add(500*time.Millisecond)))
	if listed() {
		t.Fatal("an announcement older than the leave brought the member back")
	}
	feed(newAnnouncement("workers", sk, addr, now.Add(2*time.Second)))
	if !listed() {
		t.Fatal("member not listed after it restarted")
	}
}

// TestHandleNeighborDown checks that a member whose connection gossip lost is
// not dialed again until it announces, and that the lookup always gives a
// member's latest address.
func TestHandleNeighborDown(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 0, newFakeResolver())
	m := nodes[0].m
	sk := newKey(t)
	id := sk.Public().EndpointID()
	now := time.Now()
	feed := func(port uint16, at time.Time) {
		addr := netaddr.NewEndpointAddr(id).WithIP(netip.AddrPortFrom(netip.IPv6Loopback(), port))
		b, err := newAnnouncement("workers", sk, addr, at).marshal()
		if err != nil {
			t.Fatal(err)
		}
		_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
	}
	dialPort := func() uint16 {
		addr, ok := m.dialAddr(id)
		if !ok || len(addr.IPAddrs()) == 0 {
			return 0
		}
		return addr.IPAddrs()[0].Port()
	}

	feed(9, now)
	feed(10, now.Add(time.Second))
	if got := dialPort(); got != 10 {
		t.Fatalf("lookup gives port %d after a move, want 10", got)
	}
	_, _ = m.handle(gossip.Event{Kind: gossip.NeighborDown, Peer: id})
	if got := dialPort(); got != 0 {
		t.Fatalf("lookup gives port %d after NeighborDown, want none", got)
	}
	if !addrOf(m.List(), id).IsValid() {
		t.Fatal("NeighborDown removed the member from the list; only expiry should")
	}
	feed(10, now.Add(2*time.Second))
	if got := dialPort(); got != 10 {
		t.Fatalf("lookup gives port %d after the member announced again, want 10", got)
	}
}

func TestNeedSeed(t *testing.T) {
	tests := []struct {
		name      string
		isSeed    bool
		heard     bool
		neighbors int
		want      bool
	}{
		{"seed", true, false, 0, false},
		{"joined", false, true, 2, false},
		{"seed not heard", false, false, 2, true},
		{"heard but isolated", false, true, 0, true},
		{"new", false, false, 0, true},
	}
	for _, tt := range tests {
		if got := needSeed(tt.isSeed, tt.heard, tt.neighbors); got != tt.want {
			t.Errorf("%s: needSeed = %v, want %v", tt.name, got, tt.want)
		}
	}
}

// TestSeedLeftNotRedialed checks that a seed which said it left is not
// dialed again at the address DNS still gives for it, but is dialed once DNS
// gives a new one (the seed pod came back elsewhere).
func TestSeedLeftNotRedialed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	nodes := cluster(t, ctx, 1, newFakeResolver())
	seed, m := nodes[0], nodes[1].m
	waitListed(t, ctx, idSet(nodes...), nodes...)
	id := seed.ep.ID()
	old := netaddr.NewEndpointAddr(id).WithIP(netip.MustParseAddrPort("[::1]:9"))
	m.mu.Lock()
	m.seedAddr = old
	m.mu.Unlock()

	b, err := newLeave("workers", seed.sk, time.Now()).marshal()
	if err != nil {
		t.Fatal(err)
	}
	_, _ = m.handle(gossip.Event{Kind: gossip.Received, Content: b})
	if _, ok := m.dialAddr(id); ok {
		t.Fatal("seed dialed at its old address right after it left")
	}

	m.mu.Lock()
	m.seedAddr = netaddr.NewEndpointAddr(id).WithIP(netip.MustParseAddrPort("[::1]:10"))
	m.mu.Unlock()
	if _, ok := m.dialAddr(id); !ok {
		t.Fatal("seed not dialed at a new DNS address after it left")
	}
}
