package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/netaddr"
)

func TestNotePeerPrefersThunderbolt(t *testing.T) {
	a := &app{
		transports: map[directpath.LinkKind]*transport{
			directpath.AWDL:        {kind: directpath.AWDL},
			directpath.Thunderbolt: {kind: directpath.Thunderbolt},
		},
		peers: make(map[string]*peer),
	}
	a.notePeer(advertisement{
		Node: "peer",
		Offers: []offer{
			{Kind: directpath.AWDL},
			{Kind: directpath.Thunderbolt},
		},
	})
	p := a.peers["peer"]
	if p == nil {
		t.Fatal("peer was not recorded")
	}
	if p.selected != directpath.Thunderbolt {
		t.Fatalf("selected link = %q, want %q", p.selected, directpath.Thunderbolt)
	}
	if p.status != "ready" {
		t.Fatalf("status = %q, want ready", p.status)
	}
	if p.firstSeen.IsZero() || time.Since(p.firstSeen) > time.Second {
		t.Fatalf("first seen = %v", p.firstSeen)
	}
}

func TestNotePeerFallsBackToLocal(t *testing.T) {
	a := &app{
		transports: map[directpath.LinkKind]*transport{
			localNetwork: {kind: localNetwork},
		},
		peers: make(map[string]*peer),
	}
	a.notePeer(advertisement{Node: "peer", Offers: []offer{{Kind: localNetwork}}})
	if got := a.peers["peer"].selected; got != localNetwork {
		t.Fatalf("selected link = %q, want %q", got, localNetwork)
	}
}

func TestHasInFlight(t *testing.T) {
	a := &app{peers: map[string]*peer{"peer": {inFlight: true}}}
	if !a.hasInFlightLocked() {
		t.Fatal("hasInFlightLocked = false")
	}
}

func TestAutomaticLocalTransfer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	client := newTestApp(t, ctx, "client")
	defer client.close()
	server := newTestApp(t, ctx, "server")
	defer server.close()
	client.notePeer(advertisement{Node: "server", Offers: []offer{server.transports[localNetwork].offer}})
	client.test(ctx, "server", localNetwork)
	if got := client.peers["server"].status; got != "PASS" {
		t.Fatalf("client status = %q", got)
	}
	for _, dir := range []string{client.config.evidenceDir, server.config.evidenceDir} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 0 {
			t.Fatalf("no evidence in %s", dir)
		}
	}
}

func newTestApp(t *testing.T, ctx context.Context, node string) *app {
	t.Helper()
	a := &app{
		config:     config{payload: 1 << 20, evidenceDir: t.TempDir()},
		node:       node,
		name:       node,
		transports: make(map[directpath.LinkKind]*transport),
		peers:      make(map[string]*peer),
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	var loopback net.Interface
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			loopback = iface
			break
		}
	}
	if loopback.Name == "" {
		t.Fatal("no loopback interface")
	}
	a.addTransport(ctx, localNetwork, loopback, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, net.IPv4(127, 0, 0, 255))
	if a.transports[localNetwork] == nil {
		t.Fatal("local transport was not opened")
	}
	if matches, err := filepath.Glob(filepath.Join(a.config.evidenceDir, "directpath-tui-*.json")); err != nil || len(matches) != 0 {
		t.Fatalf("initial evidence = %v, %v", matches, err)
	}
	return a
}

func TestParseCustomAddress(t *testing.T) {
	custom := netaddr.NewCustomAddr(1, []byte("[fe80::1%awdl0]:49500"))
	got, err := parseCustomAddress(custom)
	if err != nil {
		t.Fatal(err)
	}
	want := &net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 49500, Zone: "awdl0"}
	if !got.IP.Equal(want.IP) || got.Port != want.Port || got.Zone != want.Zone {
		t.Fatalf("address = %v, want %v", got, want)
	}
}

func TestHumanRate(t *testing.T) {
	if got, want := humanRate(1<<20), "1.0 MiB/s"; got != want {
		t.Fatalf("human rate = %q, want %q", got, want)
	}
	if got := rate(1024, time.Second); got != 1024 {
		t.Fatalf("rate = %v, want 1024", got)
	}
}

func TestSplitPeers(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want []string
		ok   bool
	}{
		{"empty", "", nil, true},
		{"magic dns", "peer.tailnet.ts.net", []string{"peer.tailnet.ts.net:49500"}, true},
		{"port", "100.64.0.1:9000", []string{"100.64.0.1:9000"}, true},
		{"two peers", "one.ts.net, two.ts.net", []string{"one.ts.net:49500", "two.ts.net:49500"}, true},
		{"empty peer", "one.ts.net,", nil, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := splitPeers(test.in)
			if (err == nil) != test.ok {
				t.Fatalf("splitPeers(%q) error = %v", test.in, err)
			}
			if test.ok && !slices.Equal(got, test.want) {
				t.Fatalf("splitPeers(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
}
