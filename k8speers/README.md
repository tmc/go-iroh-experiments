# k8speers

Peer discovery for iroh processes in a Kubernetes cluster, with no access to
the Kubernetes API.

A StatefulSet's pod 0 is the seed. Its key is a Secret mounted as a file, and
its endpoint ID is known in advance. Every other process resolves the seed's
headless-Service DNS name, joins a gossip topic through it, and announces its
own address. Membership is the set of signed announcements heard on the topic.

```go
m, err := k8speers.Join(ctx, ep, k8speers.Config{
	Topic:  "workers",
	Seed:   k8speers.Seed{Host: "peers-0.peers.default.svc.cluster.local", Port: 7400, ID: seedID},
	Gossip: g,
})
for snap := range m.Watch(ctx) {
	fmt.Println(len(snap), "members")
}
```

- Relays are off: Join refuses an endpoint that advertises one, and relay
  addresses in announcements are dropped. Pods must reach each other over UDP,
  so a NetworkPolicy has to allow the iroh port between members.
- If the seed is down at start, Join returns at once and keeps dialing it with
  backoff.
- A process that has not heard the seed recently re-resolves its name and
  dials again, so a seed restarted with the same key rejoins, even at a new IP.
- Members also dial each other as they are announced, so the group survives
  the seed being down.
- Members that stop announcing expire after three intervals; a member that
  reappears at a new address replaces its old one.
- Announcements are signed by the key they name, and carry the topic, so a
  process on another topic, or one that names someone else, is never listed.

`cmd/k8speers` runs one member and prints the membership as it changes.
`examples/kind` deploys a seed and four workers to a kind cluster and checks
that every pod lists all five.
