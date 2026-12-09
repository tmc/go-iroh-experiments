# irohtspolicy

`irohtspolicy` lets a Tailscale policy file decide what go-iroh peers may
do. A grant attaches values to an app capability. Each value reaches the
destination device as the `CapMap` of a WhoIs answer. This package reads
that map to decide which devices may connect, on which ALPNs, which ops
they may perform and on which topics. When the policy changes, it closes
the connections the new policy no longer allows.

Tailscale resolves groups, tags and autogroups when it compiles grants.
`irohtspolicy` never reads the policy file, so a grant to `group:iroh-eng`
or `autogroup:member` works, which irohtailnet's login allowlist cannot do.

## Policy file

A capability name is `<your domain>/cap/iroh`. Names under `tailscale.com`
are reserved. Each value is one object with these fields:

| Field | Meaning |
|---|---|
| `alpns` | Exact ALPN strings. Required: a value without it allows nothing. |
| `ops` | Op names an adapter defines, such as `blobs/get`. |
| `topics` | Topic names, such as `irc:#ops`, or `gossip:<hex>` for a public gossip topic ID. |

A request is allowed only if one value allows its ALPN, its op and its
topic. Fields from different values are never combined. There are no
wildcards. A value with an unknown field, an empty or `*` entry, or no
`alpns` is skipped: a typo, or a field from a newer version, removes
access and never widens it.

An `app` grant opens no ports. The source also needs an `ip` grant for the
iroh UDP port, and for TCP 7401 if it uses the ID or bind endpoint.

```jsonc
{
  "groups":    { "group:iroh-eng": ["alice@example.com", "bob@example.com"] },
  "tagOwners": { "tag:iroh-svc": ["autogroup:admin"] },
  "grants": [
    // network: iroh UDP and the ID/bind endpoint
    { "src": ["group:iroh-eng", "tag:iroh-svc"], "dst": ["tag:iroh-svc"],
      "ip":  ["udp:7400", "tcp:7401"] },
    // application: what eng may do on the service
    { "src": ["group:iroh-eng"], "dst": ["tag:iroh-svc"],
      "app": { "example.com/cap/iroh": [
        { "alpns": ["/iroh-gossip/1"], "topics": ["irc:#ops"] },
        { "alpns": ["/iroh-bytes/4"],  "ops": ["blobs/get"] } ] } },
    // services gossip with each other on #ops only
    { "src": ["tag:iroh-svc"], "dst": ["tag:iroh-svc"],
      "app": { "example.com/cap/iroh": [
        { "alpns": ["/iroh-gossip/1"], "topics": ["irc:#ops"] } ] } }
  ],
  "tests": [
    // network layer only: policy tests cannot see app capabilities
    { "src": "alice@example.com", "proto": "udp", "accept": ["tag:iroh-svc:7400"] },
    { "src": "carol@example.com", "proto": "udp", "deny":   ["tag:iroh-svc:7400"] }
  ]
}
```

With this file, alice may fetch blobs from a service and gossip with it on
`#ops`. She may not gossip on `#ops` over the blobs ALPN, because that
needs one value to allow both. Grants are one-way. Each device enforces
what others may do to it, so two services that both enforce need a grant
in each direction, as the third grant gives.

Policy `tests` cannot assert app capabilities. To see the effective table,
run this on the destination device:

```
irohtspolicy check -cap example.com/cap/iroh -as 100.101.102.103 -alpn /iroh-gossip/1 -topic 'irc:#ops'
```

The command is read-only. It prints the peer's identity, the values it
holds, the values it skipped and why, and the decision.

## Mode A: iroh over the tailnet

Install `Policy` in place of `irohtailnet.Admit`:

```go
lc, _ := srv.LocalClient()
policy := &irohtspolicy.Policy{WhoIs: lc, Cap: "example.com/cap/iroh", Changes: irohtspolicy.BusChanges(lc)}
go policy.Watch(ctx)
t, _ := irohtailnet.Listen(srv, 7400)
ep, _ := iroh.Bind(ctx, append(irohtailnet.Options(t, policy), iroh.WithALPNs(alpns...))...)
router, _ := policy.Router(ep, handlers) // handlers read the grant via irohtspolicy.Allowed
```

- **ID endpoint.** Serve `irohtailnet.IDHandler(policy, ...)`. A
  `Directory` cannot judge capabilities, because they are known only on
  the far side. Give it a `Select` such as `func(id irohtailnet.Identity)
  bool { return !id.Shared }` in place of `Allow`, and let each device's ID
  endpoint refuse.
- **Blobs.** Serve `irohtspolicy.BlobStore(store)` from a router handler.
  It needs the op `blobs/get`.
- **irpc.** Wrap a `Handle` function with `irohtspolicy.IRPCHandle`.
- **Gossip.** Pass `policy.GossipFilter(names)` to
  `gossip.WithTopicFilter`. `names` maps topic IDs to policy names.
  `WithTopicFilter` is a go-iroh extension with no counterpart in Rust:
  iroh has connection-level endpoint hooks, but iroh-gossip has no
  per-topic admission hook, because every topic shares one connection. The
  option is not in go-iroh v0.6.0. It lives on a go-iroh branch, and this
  module's gossip test runs against that branch with `-tags topicfilter`
  and a go.work kept out of the tree.
- **TCP services.** Judge a TCP service, such as IRC, with
  `policy.CheckRequest(ctx, addr, irohtspolicy.Request{ALPN: "irc"})`.
  `"irc"` is a pseudo-ALPN.

Three local lists narrow what the policy admits; none of them grants:

- `Require`, if set, is a required list: an `irohtailnet.Allowlist` every
  peer must also match. With a policy, agentirc's `-allow` means this;
  `SetAllowlist` sets it.
- `SharedIn` lists the logins of devices shared in from another tailnet
  that may be admitted. `SetAllowlist` sets it to the same list.
- `Deny` refuses a peer whatever its grant: a login, `tag:NAME`, or
  `endpoint:ID` for one iroh endpoint key.

### Several authorities

The tailnet policy is one `Authority`. `Policy.Authorities` trusts
others, each as a `Trusted` with a mode and a scope:

- A **grant** authority allows what its own grant allows, within its
  ceiling. One grant authority must allow a request; values are never
  merged across authorities.
- A **require** authority gates the requests in its scope: every one
  whose scope holds a request must allow it too. It never grants.
- `Deny`, and an authority answering `Deny` for a key, refuse the peer
  first. A deny entry naming a principal also refuses while its authority
  cannot say who the peer is.

An unavailable authority allows nothing, so its outage refuses only what
it granted or gated, and what a `Local` list naming its principals
covers. `ParseTrust` reads the configuration from a HuJSON trust file:

```hujson
{
  "authorities": {
    "corp": { "kind": "tailnet", "cap": "example.com/cap/iroh",
              "mode": "grant", "ceiling": "all" },
    "me":   { "kind": "local", "mode": "require",
              "scope": [{ "alpns": ["irc"] }],
              "allow": ["corp:alice@example.com", "endpoint:9a41…"] },
  },
  "deny": ["corp:carol@example.com"],
  "sharedIn": { "corp": ["dana@partner.example"] },
}
```

The parser is strict: unknown fields, unknown or unimplemented kinds
(`membership`, `roompolicy`; `token` is reserved), a missing ceiling or
scope, and unqualified entries refuse the whole file. A remote authority
may not be required for every request. `irohtspolicy check -trust FILE
-as IP -alpn A` prints every authority's answer.

### Security model

- **Who.** Every packet arrives through WireGuard, which ties its source
  address to a node key. WhoIs on that address is the identity. Nothing a
  peer says in-band changes it.
- **Default deny.** A failed WhoIs refuses the connection. So does a device
  with neither user nor tag, or a device shared in from another tailnet
  unless its exact login is on `SharedIn`: a grant with `src: ["*"]` reaches
  shared-in devices too. An accepted connection also needs a value that
  allows its ALPN.
- **Dialed connections.** A dialed connection is kept even if the remote
  holds no grant toward this node, because this node chose the peer. The
  remote is allowed nothing it starts on that connection.
- **Unsigned peers.** A peer outside tailnet lock gets every app capability
  stripped by tailscaled, so it fails closed.
- **Revocation.** `Watch` re-checks live connections because the tailnet
  sends no event when a grant is edited. `BusChanges` only brings a
  re-check forward when a peer changes. The worst case is the control
  server's push delay plus `Recheck`, plus up to 10% jitter. On a
  re-check, an accepted connection whose ALPN is no longer granted is
  closed. A narrowed op or topic takes effect on the next check a handler
  makes.

- **Limits.**
  - Gossip filtering controls neighbors, not origins. Content from a peer
    without a grant can arrive through a neighbor that has one.
  - Handlers that implement `iroh.AcceptingHandler` are refused, because
    0-RTT data would reach them before the hooks run.

### Re-check interval and cost

Set `Policy.Recheck` to a preset or to any positive duration:

| Preset | Interval | Revocation lag |
|---|---|---|
| `RecheckStrict` | 5 s | push delay + 5.5 s |
| `RecheckDefault` (or zero) | 30 s | push delay + 33 s |
| `RecheckRelaxed` | 5 min | push delay + 5.5 min |
| `RecheckHandshakeOnly` | never | until the connection closes |

A re-check costs one WhoIs per peer device with live connections,
however many connections that device has. WhoIs is a LocalAPI call.
tsnet serves it over an in-memory listener, and tailscaled over its Unix
socket. tailscaled answers it from the netmap and packet filter it
already holds (`ipn/ipnlocal/local.go` `WhoIs`, and `PeerCaps` in
`node_backend.go`). It sends nothing on the network and contacts no
control server. Each interval is jittered by up to 10% so devices do not
re-check in step. A Policy with no live connections does no work: `Watch`
sleeps until a connection is admitted. `BusChanges` holds one streaming
LocalAPI call open and polls nothing. A peer change brings the next
re-check forward, but never to within 5 seconds of the last one, or within
`Recheck` if that is shorter. Peer churn therefore costs at most one
WhoIs per device per 5 seconds.

## Mode B: iroh over the internet

Mode B is off unless `Policy.Binder` is set. Each device serves
`policy.BindHandler()` on its tailnet address. Before dialing a peer over
IP or a relay, it calls:

```go
addr, err := policy.Bind(ctx, srv.HTTPClient(), peerTailnetAddr, peerEndpointID)
conn, err := ep.Connect(ctx, addr, alpn)
```

`Bind` POSTs a statement, signed with the endpoint key, binding that
endpoint to this device for that peer until an expiry. The peer takes the
device from WhoIs on the bind connection itself, never from the
statement. It checks four things: the device, that the statement names
it as the audience, an expiry no more than `MaxBindTTL` (10 minutes)
ahead, and the signature. It answers with its own signed statement and
its iroh address, so one round trip binds both ways. No address needs
publishing.

A connection with no tailnet path is admitted only for a live binding. The
peer is judged as the bound device, by WhoIs on that device's tailnet
address, exactly as in mode A. Re-checks also close a connection whose
binding has expired.

### Security model

- **What Tailscale attests.** The bind request came from the device
  holding that node key. Tailscale also attests the device's user or tags,
  and what it may do under the current policy. It attests nothing about
  the endpoint key; the signature shows only that the key's holder
  consented.
- **Key theft.** This is the weakening against mode A. Until a binding
  expires, at most 10 minutes after it is made, whoever steals the
  endpoint key is judged as the bound device, from anywhere on the
  internet. In mode A a stolen endpoint key is useless without the
  device's node key.
- **Replay and conflicts.** A replayed statement fails from any other
  device, because of the device check, and at any other peer, because of
  the audience check. An endpoint bound to one device cannot be claimed by
  another until the binding expires. An untagged device keeps one endpoint.
- **Liveness.** Both devices must reach the tailnet at bind time and on
  every re-check. If the verifier loses its control connection, WhoIs
  answers from its last netmap. Revocation is bounded by the TTL plus
  `Recheck` only while it stays connected.
- **Relays.** A relay sees endpoint IDs, timing and sizes, but no policy
  and no plaintext.

## Testing

The tests run an in-process tailnet: testcontrol, DERP and STUN on
loopback, with no account, no auth key and no network. `SetGlobalAppCaps`
grants a capability to every device. A raw map response
(`AddRawMapResponse`) that carries only a `PacketFilter` replaces one
device's whole filter, so a test can grant one pair alone. The filter must
then carry the allow-all IP rule itself. `TestRawMapResponsePairGrant`
checks this.

The package `tailnettest` builds such tailnets for any test: N tsnet
nodes, per-pair grants (`SetGrants`), `WaitCaps`, and `ShareIn` to mark a
node as shared in from another tailnet. `tailnettest.NewHeadscale` runs
the same scenarios against headscale 0.29.8 in a container. headscale
compiles a real policy file, whose `app` grants it turns into the
`CapGrant` rules tailscaled reads, so the grant-to-CapMap path is tested
without Tailscale's control plane. It is skipped unless
`TAILNETTEST_HEADSCALE=1` is set and `docker` reaches a daemon. Nodes,
DERP and STUN stay on 127.0.0.1, and keys are made by that throwaway
server. Shared-in nodes are in-process only, because headscale has no
node sharing.

```
TAILNETTEST_HEADSCALE=1 go test -run TestHeadscale ./tailnettest
```

`go run ./testdata/mutants` applies each planted fault of the design
through `go test -overlay`, without touching the tree. It checks that the
named test turns red. Set `MUTANTS_GOWORK` to a go.work providing
`gossip.WithTopicFilter` to include the gossip tailnet mutant, and `TAILNETTEST_HEADSCALE=1` to
include the headscale mutants.
