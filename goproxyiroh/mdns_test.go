package goproxyiroh

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

func TestStartMDNS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	disc, lookup := StartMDNS(ctx, sk.Public().EndpointID(), MDNSOptions{
		ServiceName:   "goproxytest",
		LookupTimeout: 500 * time.Millisecond,
	})
	if disc == nil || lookup == nil {
		t.Fatal("StartMDNS returned nil discovery or lookup")
	}
	if lookup.IsEmpty() {
		t.Fatal("AddressLookupServices is empty after StartMDNS")
	}

	ep, err := iroh.Bind(ctx,
		iroh.WithSecretKey(sk),
		iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)),
		iroh.WithAddressLookup(lookup),
	)
	if err != nil {
		t.Fatalf("iroh.Bind: %v", err)
	}
	t.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = ep.Shutdown(sctx)
	})
	PublishEndpointMDNS(disc, ep)
}

func TestDirectAddrsForMDNS(t *testing.T) {
	tests := []struct {
		name string
		in   netip.AddrPort
		want int // exact count for concrete addrs; -1 means >= 0 for unspecified
	}{
		{"invalid", netip.AddrPort{}, 0},
		{"ipv4 loopback", netip.MustParseAddrPort("127.0.0.1:8090"), 1},
		{"ipv6 loopback", netip.MustParseAddrPort("[::1]:8090"), 1},
		{"unspecified ipv4", netip.MustParseAddrPort("0.0.0.0:8090"), -1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := directAddrsForMDNS(tt.in)
			if tt.want >= 0 && len(got) != tt.want {
				t.Errorf("directAddrsForMDNS(%v) = %v, want len %d", tt.in, got, tt.want)
			}
			for _, ap := range got {
				if ap.Port() != tt.in.Port() {
					t.Errorf("port = %d, want %d", ap.Port(), tt.in.Port())
				}
			}
		})
	}
}
