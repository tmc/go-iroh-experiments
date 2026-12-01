package irohtailnet

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	tskey "tailscale.com/types/key"
	"tailscale.com/types/views"
)

// fakePeers answers ID requests from a table keyed by tailnet IP and
// records which IPs were asked.
type fakePeers struct {
	mu    sync.Mutex
	ids   map[string]IDInfo
	asked []string
}

func (f *fakePeers) RoundTrip(r *http.Request) (*http.Response, error) {
	host := r.URL.Hostname()
	f.mu.Lock()
	f.asked = append(f.asked, host)
	info, ok := f.ids[host]
	f.mu.Unlock()
	if !ok {
		return &http.Response{StatusCode: 404, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	b, _ := json.Marshal(info)
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(string(b))), Request: r}, nil
}

func newEndpointID(t *testing.T) key.EndpointID {
	t.Helper()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	return key.EndpointID(sk.Public())
}

func TestDirectory(t *testing.T) {
	laptop, pod, mallory, carol, plus := newEndpointID(t), newEndpointID(t), newEndpointID(t), newEndpointID(t), newEndpointID(t)
	peers := &fakePeers{ids: map[string]IDInfo{
		"100.64.0.1": {ID: laptop.String(), UDP: 7400},
		"100.64.0.2": {ID: pod.String(), UDP: 7400},
		"100.64.0.3": {ID: mallory.String(), UDP: 7400},
		"100.64.0.4": {ID: carol.String(), UDP: 7400},
		"100.64.0.5": {ID: plus.String(), UDP: 7400},
	}}
	peer := func(ip string, user tailcfg.UserID, tags []string, sharer tailcfg.UserID) *ipnstate.PeerStatus {
		p := &ipnstate.PeerStatus{
			ID:              tailcfg.StableNodeID("n" + ip),
			UserID:          user,
			TailscaleIPs:    []netip.Addr{netip.MustParseAddr(ip)},
			AltSharerUserID: sharer,
		}
		if tags != nil {
			v := views.SliceOf(tags)
			p.Tags = &v
		}
		return p
	}
	st := &ipnstate.Status{
		User: map[tailcfg.UserID]tailcfg.UserProfile{
			1: {LoginName: "alice@example.com"},
			2: {LoginName: "tagged-devices"},
			3: {LoginName: "mallory@example.com"},
			4: {LoginName: "carol@other.example"},
			5: {LoginName: "alice+x@example.com"},
		},
		Peer: map[tskey.NodePublic]*ipnstate.PeerStatus{
			tskey.NewNode().Public(): peer("100.64.0.1", 1, nil, 0),
			tskey.NewNode().Public(): peer("100.64.0.2", 2, []string{"tag:agentirc-pod"}, 0),
			tskey.NewNode().Public(): peer("100.64.0.3", 3, nil, 0),
			tskey.NewNode().Public(): peer("100.64.0.4", 4, []string{"tag:agentirc-pod"}, 9),
			tskey.NewNode().Public(): peer("100.64.0.5", 5, nil, 0),
		},
	}
	d := &Directory{
		Status: func(context.Context) (*ipnstate.Status, error) { return st, nil },
		Client: &http.Client{Transport: peers},
		Allow:  Allowlist{"alice@example.com", "tag:agentirc-pod", "alice+x@example.com"},
	}
	if err := d.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	got := map[key.EndpointID]bool{}
	for _, p := range d.Peers() {
		got[p.ID] = true
	}
	for id, want := range map[key.EndpointID]bool{laptop: true, pod: true, mallory: false, carol: false, plus: false} {
		if got[id] != want {
			t.Errorf("listed(%s) = %v, want %v", id, got[id], want)
		}
	}
	for _, ip := range peers.asked {
		if ip != "100.64.0.1" && ip != "100.64.0.2" {
			t.Errorf("directory asked %s, which the allowlist does not allow", ip)
		}
	}

	// Resolve answers by endpoint ID with the tailnet address.
	var addrs []netip.AddrPort
	for item, err := range d.Resolve(context.Background(), pod) {
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range item.Addr().Addrs() {
			if ca, ok := a.(netaddr.CustomAddr); ok {
				if ap, ok := Decode(ca); ok {
					addrs = append(addrs, ap)
				}
			}
		}
	}
	if len(addrs) != 1 || addrs[0] != netip.MustParseAddrPort("100.64.0.2:7400") {
		t.Errorf("Resolve(pod) = %v, want [100.64.0.2:7400]", addrs)
	}
	for item := range d.Resolve(context.Background(), mallory) {
		t.Errorf("Resolve(mallory) = %v, want nothing", item)
	}
}
