package main

import (
	"net"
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
