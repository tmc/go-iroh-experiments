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
// A [Directory] makes the tailnet itself the rendezvous. It lists the
// tailnet's devices, keeps those the Allowlist allows, and asks each one's
// ID endpoint ([IDHandler], on [DefaultIDPort]) which iroh endpoint it
// runs. It is an [iroh.AddressResolver], so an endpoint can dial a peer by
// endpoint ID alone. The ID endpoint answers only callers Admit allows,
// refuses a Host that is not the device's own (421) and a cross-site
// browser request (403), and takes identity from WhoIs, never from a header.
//
// With [Bindings] set, Admit ties each untagged device to the first
// endpoint ID it connected with and refuses another one later. Tagged
// devices are admitted by tag alone.
//
// What Admit refuses: a login outside [ValidLogin] (a '+', or a character
// other than letters, digits, '.', '_' and '-'); a device with neither a
// user nor a tag, as a Funnel connection would be; and a device shared in
// from another tailnet unless its exact login is listed. Nothing here opens
// a Funnel listener.
//
// [StartPod] brings up a device that cannot log in interactively, such as
// a Kubernetes pod: an ephemeral, tagged device whose state is in memory,
// logged in with an auth key read from a file. It refuses a credential in
// the environment ([CheckEnv]) and a device that comes up without its tag.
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
