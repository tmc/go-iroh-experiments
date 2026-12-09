package irohtspolicy

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// fakeWhoIs answers WhoIs from a table keyed by ip:port. Like the real
// one, it also accepts a bare IP.
type fakeWhoIs map[string]*apitype.WhoIsResponse

func (f fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if r, ok := f[addr]; ok {
		return r, nil
	}
	if ip, err := netip.ParseAddr(addr); err == nil {
		for k, r := range f {
			if ap, err := netip.ParseAddrPort(k); err == nil && ap.Addr() == ip {
				return r, nil
			}
		}
	}
	return nil, errors.New("no such peer")
}

func user(login string, cm tailcfg.PeerCapMap) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Name: "laptop.", StableID: tailcfg.StableNodeID("n-" + login)},
		UserProfile: &tailcfg.UserProfile{LoginName: login},
		CapMap:      cm,
	}
}

func tagged(cm tailcfg.PeerCapMap, tags ...string) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Name: "server.", StableID: "n-server", Tags: tags},
		UserProfile: &tailcfg.UserProfile{LoginName: "tagged-devices"},
		CapMap:      cm,
	}
}

func shared(login string, cm tailcfg.PeerCapMap) *apitype.WhoIsResponse {
	r := user(login, cm)
	r.Node.Sharer = 9
	return r
}

const (
	alice   = "100.64.0.1:7400"
	bob     = "100.64.0.2:7400"
	svc     = "100.64.0.3:7400"
	guest   = "100.64.0.4:7400"
	mallory = "100.64.0.5:7400"
	ghost   = "100.64.0.9:7400"
)

func testWhoIs() fakeWhoIs {
	gossip := capMap(`{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`)
	return fakeWhoIs{
		alice:   user("alice@example.com", gossip),
		bob:     user("bob@example.com", nil),
		svc:     tagged(gossip, "tag:iroh-svc"),
		guest:   shared("guest@other.example", gossip),
		mallory: user("mallory@example.com", capMap(`{"alpns":["/iroh-gossip/1"],"extra":1}`)),
	}
}

func TestPolicyAdmit(t *testing.T) {
	tests := []struct {
		name     string
		require  irohtailnet.Allowlist
		sharedIn irohtailnet.Allowlist
		deny     []string
		addr     string
		side     iroh.Side
		alpn     string
		want     bool
	}{
		{"granted alpn", nil, nil, nil, alice, iroh.SideServer, gossipALPN, true},
		{"other alpn", nil, nil, nil, alice, iroh.SideServer, blobsALPN, false},
		{"identity without capability is denied", nil, nil, nil, bob, iroh.SideServer, gossipALPN, false},
		{"identity without capability may be dialed", nil, nil, nil, bob, iroh.SideClient, gossipALPN, true},
		{"unknown source refused", nil, nil, nil, ghost, iroh.SideServer, gossipALPN, false},
		{"unknown source refused when dialed", nil, nil, nil, ghost, iroh.SideClient, gossipALPN, false},
		{"tagged device by grant", nil, nil, nil, svc, iroh.SideServer, gossipALPN, true},
		{"shared-in device refused despite grant", nil, nil, nil, guest, iroh.SideServer, gossipALPN, false},
		{"shared-in device refused when dialed", nil, nil, nil, guest, iroh.SideClient, gossipALPN, false},
		{"shared-in device by login", nil, irohtailnet.Allowlist{"guest@other.example"}, nil, guest, iroh.SideServer, gossipALPN, true},
		{"shared-in list does not grant", nil, irohtailnet.Allowlist{"guest@other.example"}, nil, guest, iroh.SideServer, blobsALPN, false},
		{"require refuses", irohtailnet.Allowlist{"bob@example.com"}, nil, nil, alice, iroh.SideServer, gossipALPN, false},
		{"require refuses when dialed", irohtailnet.Allowlist{"bob@example.com"}, nil, nil, alice, iroh.SideClient, gossipALPN, false},
		{"require still needs a grant", irohtailnet.Allowlist{"bob@example.com"}, nil, nil, bob, iroh.SideServer, gossipALPN, false},
		{"require by tag", irohtailnet.Allowlist{"tag:iroh-svc"}, nil, nil, svc, iroh.SideServer, gossipALPN, true},
		{"require does not admit shared-in", irohtailnet.Allowlist{"guest@other.example"}, nil, nil, guest, iroh.SideServer, gossipALPN, false},
		{"shared-in still needs require", irohtailnet.Allowlist{"alice@example.com"}, irohtailnet.Allowlist{"guest@other.example"}, nil, guest, iroh.SideServer, gossipALPN, false},
		{"deny by login", nil, nil, []string{"alice@example.com"}, alice, iroh.SideServer, gossipALPN, false},
		{"deny by login when dialed", nil, nil, []string{"alice@example.com"}, alice, iroh.SideClient, gossipALPN, false},
		{"deny by tag", nil, nil, []string{"tag:iroh-svc"}, svc, iroh.SideServer, gossipALPN, false},
		{"deny wins over require", irohtailnet.Allowlist{"alice@example.com"}, nil, []string{"alice@example.com"}, alice, iroh.SideServer, gossipALPN, false},
		{"deny of another peer", nil, nil, []string{"bob@example.com", "tag:other"}, alice, iroh.SideServer, gossipALPN, true},
		{"invalid deny entry refuses all", nil, nil, []string{"bob"}, alice, iroh.SideServer, gossipALPN, false},
		{"invalid deny endpoint refuses all", nil, nil, []string{"endpoint:nope"}, alice, iroh.SideServer, gossipALPN, false},
		{"malformed value skipped", nil, nil, nil, mallory, iroh.SideServer, gossipALPN, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := &Policy{WhoIs: testWhoIs(), Cap: testCap, Require: tt.require, SharedIn: tt.sharedIn, Deny: tt.deny, Logf: t.Logf}
			_, _, err := p.admit(context.Background(), tt.addr, key.EndpointID{}, tt.side, tt.alpn)
			if got := err == nil; got != tt.want {
				t.Fatalf("admit = %v, want allowed=%v", err, tt.want)
			}
			if err != nil {
				var rej *iroh.HandshakeRejectError
				if !errors.As(err, &rej) || rej.Code != irohtailnet.RejectCode {
					t.Fatalf("refusal is %v, want a handshake reject with code %#x", err, irohtailnet.RejectCode)
				}
			}
		})
	}
}

// A deny entry naming an endpoint ID refuses that key, dialed or
// accepted, whatever the device's grant.
func TestDenyEndpoint(t *testing.T) {
	denied, other := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	p := &Policy{WhoIs: testWhoIs(), Cap: testCap, Deny: []string{"endpoint:" + denied.String()}}
	ctx := context.Background()
	for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
		if _, _, err := p.admit(ctx, alice, denied, side, gossipALPN); err == nil {
			t.Errorf("%v: denied endpoint admitted", side)
		}
		if _, _, err := p.admit(ctx, alice, other, side, gossipALPN); err != nil {
			t.Errorf("%v: other endpoint refused: %v", side, err)
		}
	}
}

// SetAllowlist gives -allow its meaning alongside a policy: required of
// every peer, and the way a shared-in device is admitted.
func TestSetAllowlist(t *testing.T) {
	p := &Policy{WhoIs: testWhoIs(), Cap: testCap}
	p.SetAllowlist(irohtailnet.Allowlist{"guest@other.example", "tag:iroh-svc"})
	ctx := context.Background()
	for addr, want := range map[string]bool{alice: false, svc: true, guest: true, bob: false} {
		if _, _, err := p.admit(ctx, addr, key.EndpointID{}, iroh.SideServer, gossipALPN); (err == nil) != want {
			t.Errorf("admit(%s) = %v, want allowed=%v", addr, err, want)
		}
	}
}

func TestPolicyMisconfigured(t *testing.T) {
	for name, p := range map[string]*Policy{
		"no whois": {Cap: testCap},
		"no cap":   {WhoIs: testWhoIs()},
	} {
		if _, _, err := p.admit(context.Background(), alice, key.EndpointID{}, iroh.SideServer, gossipALPN); err == nil {
			t.Errorf("%s: admitted", name)
		}
	}
}

func TestPolicyCheck(t *testing.T) {
	p := &Policy{WhoIs: testWhoIs(), Cap: testCap}
	ctx := context.Background()
	for addr, want := range map[string]bool{alice: true, svc: true, bob: false, guest: false, ghost: false, mallory: false} {
		if _, err := p.Check(ctx, addr); (err == nil) != want {
			t.Errorf("Check(%s) = %v, want allowed=%v", addr, err, want)
		}
	}
	irc := Request{ALPN: "irc"}
	p.WhoIs = fakeWhoIs{
		alice: user("alice@example.com", capMap(`{"alpns":["irc"]}`)),
		bob:   user("bob@example.com", capMap(`{"alpns":["/iroh-gossip/1"]}`)),
	}
	if _, err := p.CheckRequest(ctx, alice, irc); err != nil {
		t.Errorf("CheckRequest(alice, irc) = %v", err)
	}
	if _, err := p.CheckRequest(ctx, bob, irc); err == nil {
		t.Error("CheckRequest(bob, irc) allowed a peer with no irc grant")
	}
	var _ irohtailnet.Checker = p
}

// acceptingHandler implements iroh.AcceptingHandler, which can hand out a
// connection through 0-RTT before the hooks run.
type acceptingHandler struct{}

func (acceptingHandler) Accept(context.Context, *iroh.Conn) error { return nil }
func (acceptingHandler) OnAccepting(context.Context, *iroh.Accepting) (*iroh.Conn, error) {
	return nil, errors.New("unused")
}

func TestRouterRefusesAcceptingHandler(t *testing.T) {
	ctx := context.Background()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
		iroh.WithoutRelayTransports(), iroh.WithoutNetReport())
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)
	p := &Policy{WhoIs: testWhoIs(), Cap: testCap}
	r, err := p.Router(ep, map[string]iroh.ProtocolHandler{"x/1": acceptingHandler{}})
	if err == nil {
		r.Shutdown(ctx)
		t.Fatal("Router wrapped a handler that implements iroh.AcceptingHandler")
	}
}

func TestAllowedWithoutConnection(t *testing.T) {
	if Allowed(context.Background(), "", "") {
		t.Fatal("Allowed with no connection in the context")
	}
	if _, ok := GrantFrom(context.Background()); ok {
		t.Fatal("GrantFrom found a grant in an empty context")
	}
}

// A context carries the live grant: narrowing it after the handler starts
// takes effect on the next check.
func TestAllowedIsLive(t *testing.T) {
	st := &connState{alpn: gossipALPN}
	g, _ := Parse(capMap(`{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`), testCap)
	st.set(irohtailnet.Identity{Login: "alice@example.com"}, g)
	ctx := context.WithValue(context.Background(), ctxKey{}, st)
	if !Allowed(ctx, "", "irc:#ops") {
		t.Fatal("granted topic not allowed")
	}
	narrowed, _ := Parse(capMap(`{"alpns":["/iroh-gossip/1"]}`), testCap)
	st.set(irohtailnet.Identity{Login: "alice@example.com"}, narrowed)
	if Allowed(ctx, "", "irc:#ops") {
		t.Fatal("topic still allowed after the grant was narrowed")
	}
	if !Allowed(ctx, "", "") {
		t.Fatal("ALPN no longer allowed after narrowing topics only")
	}
}
