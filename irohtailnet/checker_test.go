package irohtailnet

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	tskey "tailscale.com/types/key"
)

// checkFunc is a Checker other than *Admit.
type checkFunc func(ctx context.Context, remoteAddr string) (Identity, error)

func (f checkFunc) Check(ctx context.Context, remoteAddr string) (Identity, error) {
	return f(ctx, remoteAddr)
}

func TestIDHandlerChecker(t *testing.T) {
	only := checkFunc(func(_ context.Context, addr string) (Identity, error) {
		if addr == "100.64.0.1:1" {
			return Identity{Login: "alice@example.com"}, nil
		}
		return Identity{}, errors.New("no")
	})
	h := IDHandler(only, []string{"100.64.0.9"}, IDInfo{ID: "abc", UDP: 7400})
	for remote, want := range map[string]int{"100.64.0.1:1": 200, "100.64.0.2:1": 403} {
		r := httptest.NewRequest(http.MethodGet, "http://100.64.0.9:7401"+IDPath, nil)
		r.RemoteAddr = remote
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("caller %s: status %d, want %d", remote, w.Code, want)
		}
	}
}

func TestDirectorySelect(t *testing.T) {
	alice, bob := newEndpointID(t), newEndpointID(t)
	peers := &fakePeers{ids: map[string]IDInfo{
		"100.64.0.1": {ID: alice.String(), UDP: 7400},
		"100.64.0.2": {ID: bob.String(), UDP: 7400},
	}}
	st := &ipnstate.Status{
		User: map[tailcfg.UserID]tailcfg.UserProfile{
			1: {LoginName: "alice@example.com"},
			2: {LoginName: "bob@other.example"},
		},
		Peer: map[tskey.NodePublic]*ipnstate.PeerStatus{
			tskey.NewNode().Public(): {ID: "n1", UserID: 1, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.1")}},
			tskey.NewNode().Public(): {ID: "n2", UserID: 2, TailscaleIPs: []netip.Addr{netip.MustParseAddr("100.64.0.2")}, AltSharerUserID: 9},
		},
	}
	d := &Directory{
		Status: func(context.Context) (*ipnstate.Status, error) { return st, nil },
		Client: &http.Client{Transport: peers},
		// Allow is empty and would ask nobody; Select replaces it.
		Select: func(id Identity) bool { return !id.Shared },
	}
	if err := d.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[key.EndpointID]bool{}
	for _, p := range d.Peers() {
		got[p.ID] = true
	}
	if !got[alice] || got[bob] {
		t.Fatalf("listed %v; want alice only (bob is shared in)", got)
	}
}

func TestSource(t *testing.T) {
	tn := netip.MustParseAddrPort("100.64.0.5:7000")
	got, ok := Source([]iroh.PathInfo{{}, {HasAddr: true, Addr: Encode(tn)}})
	if !ok || got != tn {
		t.Fatalf("Source = %v, %v; want %v, true", got, ok, tn)
	}
}
