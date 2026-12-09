package irohtspolicy

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/client/tailscale/apitype"
)

// countingWhoIs answers like testWhoIs for any port of a known device and
// counts lookups per device IP.
type countingWhoIs struct {
	who fakeWhoIs
	mu  sync.Mutex
	n   map[string]int
}

func (c *countingWhoIs) WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
	ip := deviceKey(addr)
	c.mu.Lock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[ip]++
	c.mu.Unlock()
	return c.who.WhoIs(ctx, ip)
}

func (c *countingWhoIs) counts() map[string]int {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[string]int{}
	for k, v := range c.n {
		out[k] = v
	}
	return out
}

// addConns registers n connections from each of addrs' devices, each on
// its own port, as if admitted.
func addConns(t *testing.T, p *Policy, n int, logins map[string]string) {
	t.Helper()
	g, _ := Parse(capMap(`{"alpns":["/iroh-gossip/1"]}`), testCap)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.conns == nil {
		p.conns = map[*iroh.Conn]*connState{}
	}
	for addr, stable := range logins {
		ip := netip.MustParseAddrPort(addr).Addr()
		for i := range n {
			st := &connState{conn: new(iroh.Conn), addr: netip.AddrPortFrom(ip, uint16(40000+i)).String(), alpn: gossipALPN, side: iroh.SideServer}
			st.set(irohtailnet.Identity{StableID: stable}, g)
			p.conns[st.conn] = st
		}
	}
}

var twoDevices = map[string]string{alice: "n-alice@example.com", svc: "n-server"}

// A re-check costs one WhoIs per device, however many connections it has.
func TestRecheckCoalescesPerDevice(t *testing.T) {
	who := &countingWhoIs{who: testWhoIs()}
	p := &Policy{WhoIs: who, Cap: testCap}
	addConns(t, p, 5, twoDevices)
	p.recheck(context.Background())
	got := who.counts()
	if len(got) != 2 || got["100.64.0.1"] != 1 || got["100.64.0.3"] != 1 {
		t.Fatalf("one re-check of 10 connections on 2 devices made lookups %v, want one per device", got)
	}
}

// An idle Policy, with N connections, makes at most one WhoIs per device
// per interval; with none, it makes none.
func TestWatchLookupRate(t *testing.T) {
	const (
		every = 50 * time.Millisecond
		run   = time.Second
	)
	watch := func(p *Policy) {
		ctx, cancel := context.WithTimeout(context.Background(), run)
		defer cancel()
		p.Watch(ctx)
	}

	idle := &countingWhoIs{who: testWhoIs()}
	watch(&Policy{WhoIs: idle, Cap: testCap, Recheck: every})
	if got := idle.counts(); len(got) != 0 {
		t.Fatalf("a Policy with no connections looked up %v", got)
	}

	busy := &countingWhoIs{who: testWhoIs()}
	p := &Policy{WhoIs: busy, Cap: testCap, Recheck: every}
	addConns(t, p, 8, twoDevices)
	watch(p)
	// With jitter the shortest interval is 0.9*every.
	limit := int(run/(every-every/10)) + 1
	got := busy.counts()
	t.Logf("lookups over %v with Recheck %v: %v (limit %d per device)", run, every, got, limit)
	if len(got) != 2 {
		t.Fatalf("lookups %v, want both devices re-checked", got)
	}
	for ip, n := range got {
		if n > limit {
			t.Errorf("device %s: %d lookups in %v, more than one per interval (%d)", ip, n, run, limit)
		}
		if n < limit/2 {
			t.Errorf("device %s: only %d lookups in %v; Watch is not re-checking every %v", ip, n, run, every)
		}
	}
}

// A storm of change events re-checks at most once per changeFloor.
func TestChangesFloor(t *testing.T) {
	defer func(f time.Duration) { changeFloor = f }(changeFloor)
	changeFloor = 100 * time.Millisecond
	const run = time.Second
	ctx, cancel := context.WithTimeout(context.Background(), run)
	defer cancel()
	who := &countingWhoIs{who: testWhoIs()}
	storm := func(ctx context.Context) (<-chan struct{}, error) {
		ch := make(chan struct{})
		go func() {
			for {
				select {
				case ch <- struct{}{}:
				case <-ctx.Done():
					return
				}
			}
		}()
		return ch, nil
	}
	p := &Policy{WhoIs: who, Cap: testCap, Recheck: time.Hour, Changes: storm}
	addConns(t, p, 4, twoDevices)
	p.Watch(ctx)
	limit := int(run/changeFloor) + 1
	got := who.counts()
	t.Logf("lookups over %v of constant change events, floor %v: %v (limit %d per device)", run, changeFloor, got, limit)
	if len(got) != 2 {
		t.Fatalf("lookups %v, want both devices re-checked", got)
	}
	for ip, n := range got {
		if n > limit {
			t.Errorf("device %s: %d lookups in %v, more than one per %v", ip, n, run, changeFloor)
		}
		if n < limit/2 {
			t.Errorf("device %s: only %d lookups in %v; changes are not re-checking", ip, n, run)
		}
	}
}

func TestRecheckHandshakeOnly(t *testing.T) {
	who := &countingWhoIs{who: testWhoIs()}
	p := &Policy{WhoIs: who, Cap: testCap, Recheck: RecheckHandshakeOnly}
	addConns(t, p, 2, twoDevices)
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if err := p.Watch(ctx); err != nil {
		t.Fatalf("Watch with RecheckHandshakeOnly = %v, want nil at once", err)
	}
	if got := who.counts(); len(got) != 0 {
		t.Fatalf("handshake-only Policy looked up %v", got)
	}
}

func TestJitter(t *testing.T) {
	for range 1000 {
		if d := jitter(RecheckDefault); d < 27*time.Second || d >= 33*time.Second {
			t.Fatalf("jitter(30s) = %v, want within 10%%", d)
		}
	}
}
