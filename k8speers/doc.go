// Package k8speers lets iroh processes in a Kubernetes cluster find each other
// without the Kubernetes API.
//
// One process is the seed: pod 0 of a StatefulSet, whose iroh key is a stable
// Secret mounted as a file. The seed is reached through its headless Service
// DNS name, resolved to the pod IP, and its endpoint ID is known in advance
// (the public half of that key, usually shipped in a ConfigMap). Every other
// process joins a gossip topic bootstrapped from the seed and announces its
// own address; membership is what the topic hears.
//
// A process is listed only when it announces on the same topic, signed by the
// endpoint key it names. A process configured with another seed ID never
// completes the seed handshake, so it never joins.
//
//	lookup := &iroh.AddressLookupServices{}
//	ep, _ := iroh.Bind(ctx, iroh.WithSecretKey(sk), iroh.WithAddressLookup(lookup),
//		iroh.WithTransportConfig(k8speers.TransportConfig(k8speers.DefaultInterval)),
//		iroh.WithBindAddr(netip.MustParseAddrPort("[::]:7400")))
//	g := gossip.NewGossip(ep)
//	// serve g.Handler() for gossip.ALPN on an iroh.Router
//	m, err := k8speers.Join(ctx, ep, k8speers.Config{
//		Topic:  "workers",
//		Seed:   k8speers.Seed{Host: "peers-0.peers.default.svc.cluster.local", Port: 7400, ID: seedID},
//		Gossip: g,
//		Lookup: lookup,
//	})
//	for snap := range m.Watch(ctx) { ... }
//
// Join refuses an endpoint that advertises a relay, so traffic stays on the
// cluster network. Pods must therefore reach each other directly over UDP: a
// NetworkPolicy that selects these pods has to allow ingress on the iroh UDP
// port from the other members, or joins fail.
//
// Gossip is given members by endpoint ID only, and the endpoint resolves each
// dial through the membership: a member's latest announced address, or
// nothing for one that has expired or whose connection gossip has lost.
// Gossip keeps any address it is handed, so handing it addresses would leave
// it dialing a restarted member's old IP, and a dial to an address where
// nothing listens holds that member's send queue (and every sender blocked
// on it) for the QUIC handshake timeout.
//
// A process that dies without closing its connections (killed, or its node
// lost) leaves the others holding a connection gossip keeps writing to. Bind
// with [TransportConfig] so it is given up within a few intervals; with
// iroh's defaults a seed restarted after such a death is unreachable for 15
// to 30 seconds.
//
// Failure handling: if the seed is unreachable at start, Join keeps retrying
// with backoff in the background and returns at once. A process that has not
// heard the seed within three announce intervals re-resolves the seed name and
// dials it again, which reconnects a seed restarted with the same key (even at
// a new pod IP) and heals the seed's own empty view after it restarts. Members
// that stop announcing expire after the same interval, and a member that
// reappears at a new address replaces its old one.
package k8speers
