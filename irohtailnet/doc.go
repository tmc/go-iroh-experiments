// Package irohtailnet runs go-iroh endpoints that are reachable only over a
// Tailscale tailnet.
//
// A [Transport] is an [iroh.CustomTransport] that carries iroh's QUIC
// datagrams over a [tsnet.Server]'s userspace UDP. The endpoint built from
// [Options] binds no host socket and advertises only custom addresses that
// hold its tailnet ip:port, so the only way to reach it is through the
// tailnet's WireGuard, which ties every source address to a node key.
//
// Binding a host socket to the machine's tailnet address is not the same
// thing. macOS and Linux deliver a packet addressed to any local IP on any
// interface, so a neighbour on the LAN that routes 100.64.0.0/10 at this
// host reaches such a socket without touching the tailnet.
//
// [Admit] is an [iroh.EndpointHooks] that checks each completed handshake.
// It looks up the peer's tailnet source address with WhoIs and accepts the
// connection only if the login or a device tag is on an [Allowlist].
// Nothing is allowed by default, and a failed lookup is a refusal.
//
// Typical use:
//
//	srv := &tsnet.Server{Hostname: "echo"}
//	if _, err := srv.Up(ctx); err != nil { ... }
//	lc, _ := srv.LocalClient()
//	t, _ := irohtailnet.Listen(srv, 0)
//	admit := &irohtailnet.Admit{WhoIs: lc, Allow: irohtailnet.Allowlist{"alice@example.com"}}
//	ep, _ := iroh.Bind(ctx, irohtailnet.Options(t, admit)...)
//
// [Options] turns off IP transports, relays and net_report. NAT-PMP, address
// lookup and mDNS are off unless asked for; adding any of them would publish
// or probe outside the tailnet, so do not.
package irohtailnet
