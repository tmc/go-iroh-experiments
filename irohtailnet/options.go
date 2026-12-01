package irohtailnet

import "github.com/tmc/go-iroh/iroh"

// Options returns the endpoint options that make t the endpoint's only
// carrier: IP transports, relays and net_report are off, and admit, if not
// nil, judges every handshake. go-iroh already skips net_report when no
// relay is configured; turning it off as well keeps it off if a later
// option adds a relay. Append [iroh.WithALPNs] and other options
// that do not add a carrier or publish an address.
func Options(t *Transport, admit iroh.EndpointHooks) []iroh.Option {
	opts := []iroh.Option{
		iroh.WithCustomTransport(t),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
		iroh.WithoutNetReport(),
	}
	if admit != nil {
		opts = append(opts, iroh.WithHooks(admit))
	}
	return opts
}
