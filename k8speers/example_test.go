package k8speers_test

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh-experiments/k8speers"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
)

// loopback resolves every name to ::1, standing in for cluster DNS.
type loopback struct{}

func (loopback) LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error) {
	return []netip.Addr{netip.IPv6Loopback()}, nil
}

// start binds an endpoint on loopback and serves gossip on it.
func start(ctx context.Context) (*iroh.Endpoint, *gossip.Gossip, *iroh.AddressLookupServices, func()) {
	lookup := &iroh.AddressLookupServices{}
	ep, err := iroh.Bind(ctx,
		iroh.WithAddressLookup(lookup),
		iroh.WithTransportConfig(k8speers.TransportConfig(100*time.Millisecond)),
		iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		panic(err)
	}
	g := gossip.NewGossip(ep)
	r, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: g.Handler()}, nil)
	if err != nil {
		panic(err)
	}
	return ep, g, lookup, func() {
		_ = r.Shutdown(ctx)
		g.Shutdown(ctx)
		_ = ep.Shutdown(ctx)
	}
}

func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// The seed is pod 0; everyone else knows its name, port and ID.
	seedEP, seedG, seedLookup, stopSeed := start(ctx)
	defer stopSeed()
	seed := k8speers.Seed{Host: "peers-0.peers", Port: seedEP.LocalAddr().Port(), ID: seedEP.ID()}

	cfg := k8speers.Config{Topic: "workers", Seed: seed, Resolver: loopback{}, Interval: 100 * time.Millisecond}
	cfg.Gossip, cfg.Lookup = seedG, seedLookup
	seedM, err := k8speers.Join(ctx, seedEP, cfg)
	if err != nil {
		panic(err)
	}
	defer seedM.Close()

	for range 2 {
		ep, g, lookup, stop := start(ctx)
		defer stop()
		cfg.Gossip, cfg.Lookup = g, lookup
		m, err := k8speers.Join(ctx, ep, cfg)
		if err != nil {
			panic(err)
		}
		defer m.Close()
	}

	for snap := range seedM.Watch(ctx) {
		if len(snap) == 3 {
			fmt.Println("members:", len(snap))
			break
		}
	}
	// Output:
	// members: 3
}
