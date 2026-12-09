package irohtspolicy

import (
	"context"
	"testing"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/client/tailscale/apitype"
)

func TestRecheckOne(t *testing.T) {
	gossip := capMap(`{"alpns":["/iroh-gossip/1"]}`)
	tests := []struct {
		name      string
		was       string // the stable ID admitted
		now       fakeWhoIs
		side      iroh.Side
		wantClose bool
		wantGrant bool
	}{
		{"unchanged", "n-alice@example.com", fakeWhoIs{alice: user("alice@example.com", gossip)}, iroh.SideServer, false, true},
		{"grant removed, accepted", "n-alice@example.com", fakeWhoIs{alice: user("alice@example.com", nil)}, iroh.SideServer, true, false},
		{"grant removed, dialed", "n-alice@example.com", fakeWhoIs{alice: user("alice@example.com", nil)}, iroh.SideClient, false, false},
		{"device gone", "n-alice@example.com", fakeWhoIs{}, iroh.SideClient, true, false},
		{"address reassigned", "n-alice@example.com", fakeWhoIs{alice: user("bob@example.com", gossip)}, iroh.SideServer, true, false},
		{"now shared in", "n-alice@example.com", fakeWhoIs{alice: shared("alice@example.com", gossip)}, iroh.SideClient, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Policy{WhoIs: tt.now, Cap: testCap, Logf: t.Logf}
			g, _ := Parse(gossip, testCap)
			st := &connState{addr: alice, alpn: gossipALPN, side: tt.side}
			st.set(irohtailnet.Identity{Login: "alice@example.com", StableID: tt.was}, g)
			reason := p.recheckState(context.Background(), st)
			if got := reason != ""; got != tt.wantClose {
				t.Fatalf("recheck closes = %v (%q), want %v", got, reason, tt.wantClose)
			}
			if tt.wantClose {
				return
			}
			if got := st.current().Allows(Request{ALPN: gossipALPN}); got != tt.wantGrant {
				t.Fatalf("grant after recheck allows = %v, want %v", got, tt.wantGrant)
			}
		})
	}
}

// ctxWhoIs fails as a lookup does when its context is canceled.
type ctxWhoIs struct{ fakeWhoIs }

func (w ctxWhoIs) WhoIs(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return w.fakeWhoIs.WhoIs(ctx, addr)
}

// Stopping Watch must not read as a failed lookup and close everything.
func TestRecheckStopping(t *testing.T) {
	p := &Policy{WhoIs: ctxWhoIs{testWhoIs()}, Cap: testCap}
	g, _ := Parse(capMap(`{"alpns":["/iroh-gossip/1"]}`), testCap)
	st := &connState{addr: alice, alpn: gossipALPN, side: iroh.SideServer}
	st.set(irohtailnet.Identity{Login: "alice@example.com", StableID: "n-alice@example.com"}, g)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if reason := p.recheckState(ctx, st); reason != "" {
		t.Fatalf("recheck with a stopped context closes: %q", reason)
	}
}

// recheckState re-checks st alone.
func (p *Policy) recheckState(ctx context.Context, st *connState) string {
	return p.recheckOne(st, p.lookup(ctx, st.addr))
}
