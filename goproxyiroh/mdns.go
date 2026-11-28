package goproxyiroh

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh/dns"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/iroh/mdns"
	"github.com/tmc/go-iroh/key"
)

// MDNSOptions configures local-network endpoint discovery via mDNS.
type MDNSOptions struct {
	// ServiceName overrides [mdns.DefaultServiceName] ("irohv1") when non-empty.
	ServiceName string

	// Passive disables publishing while still listening and resolving peers.
	Passive bool

	// LookupTimeout bounds how long Resolve waits on a cache miss.
	// Non-positive values use the default.
	LookupTimeout time.Duration

	// Logger receives mDNS publish warnings; nil discards them.
	Logger *slog.Logger
}

// StartMDNS starts a local-network mDNS discovery service for id, registers it
// as both publisher and resolver on a new [iroh.AddressLookupServices], and
// returns both. The discovery listener runs in a background goroutine until
// ctx is cancelled.
//
// Pass [iroh.WithAddressLookup](lookup) to [iroh.Bind] and call
// [PublishEndpointMDNS] once the endpoint is bound so LAN peers can discover
// and dial id without manual address exchange.
func StartMDNS(ctx context.Context, id key.EndpointID, opts MDNSOptions) (*mdns.Discovery, *iroh.AddressLookupServices) {
	logger := opts.Logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	var mopts []mdns.Option
	mopts = append(mopts, mdns.WithLogger(logger))
	if opts.ServiceName != "" {
		mopts = append(mopts, mdns.WithServiceName(opts.ServiceName))
	}
	if opts.Passive {
		mopts = append(mopts, mdns.WithPassive(true))
	}
	if opts.LookupTimeout > 0 {
		mopts = append(mopts, mdns.WithLookupTimeout(opts.LookupTimeout))
	}
	disc := mdns.New(id, mopts...)
	go func() { _ = disc.Start(ctx) }()

	var services iroh.AddressLookupServices
	services.AddPublisher(disc)
	services.AddResolver(disc)
	return disc, &services
}

// PublishEndpointMDNS advertises ep's direct addresses on d. When ep is bound
// to an unspecified address (0.0.0.0 or ::), it advertises the host's
// non-loopback interface addresses on ep's bound port so LAN peers receive
// dialable addresses.
func PublishEndpointMDNS(d *mdns.Discovery, ep *iroh.Endpoint) {
	if d == nil || ep == nil {
		return
	}
	addrs := directAddrsForMDNS(ep.LocalAddr())
	if len(addrs) == 0 {
		return
	}
	var data dns.EndpointData
	data.AddIPAddrs(addrs...)
	d.Publish(data)
}

func directAddrsForMDNS(local netip.AddrPort) []netip.AddrPort {
	if !local.IsValid() {
		return nil
	}
	if !local.Addr().IsUnspecified() {
		return []netip.AddrPort{local}
	}
	port := local.Port()
	ifaces, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var addrs []netip.AddrPort
	for _, a := range ifaces {
		ipNet, ok := a.(*net.IPNet)
		if !ok || ipNet.IP == nil {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipNet.IP)
		if !ok {
			continue
		}
		ip = ip.Unmap()
		if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() {
			continue
		}
		if local.Addr().Is4() && !ip.Is4() {
			continue
		}
		addrs = append(addrs, netip.AddrPortFrom(ip, port))
	}
	return addrs
}
