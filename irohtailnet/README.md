# irohtailnet

`irohtailnet` runs a go-iroh endpoint that can be reached only over a
Tailscale tailnet, and only by the tailnet logins or device tags you name.

The endpoint's one carrier is a custom transport over a
[tsnet](https://pkg.go.dev/tailscale.com/tsnet) server's userspace UDP. IP
transports, relays and net_report are off, so the endpoint binds no host
socket and its address holds nothing but its tailnet ip:port. A plain iroh
endpoint has nothing to dial.

Binding a host socket to the machine's tailnet address would not do the same
job. macOS and Linux accept a packet addressed to any local IP on any
interface, so a LAN neighbour that routes 100.64.0.0/10 at the host reaches
that socket without going near the tailnet. Over tsnet every datagram arrives
through WireGuard, which ties its source address to a node key.

`Admit` checks each completed handshake: it looks up the peer's tailnet source
with WhoIs and keeps the connection only if the login or a device tag is on
the allowlist. Nothing is allowed by default, and a failed lookup is a
refusal. A tagged device matches only by tag, never by the placeholder login
Tailscale reports for it.

```go
t, err := irohtailnet.Listen(srv, 0) // srv is an up *tsnet.Server
lc, _ := srv.LocalClient()
admit := &irohtailnet.Admit{WhoIs: lc, Allow: irohtailnet.Allowlist{"alice@example.com", "tag:server"}}
ep, err := iroh.Bind(ctx, irohtailnet.Options(t, admit)...)
```

Do not add NAT-PMP, address lookup (pkarr, DNS) or mDNS to such an endpoint:
each one publishes or probes outside the tailnet.

## Finding peers

`Directory` lists the tailnet's devices, keeps the ones the allowlist allows,
and asks each one's ID endpoint (`IDHandler`, TCP 7401 by default) for its
iroh endpoint ID. Give it to the endpoint with `iroh.WithAddressLookup` and
peers can be dialed by endpoint ID alone. A device's answer is not trusted:
the dial checks the ID in the TLS handshake.

The ID endpoint answers only callers `Admit` allows. It answers 421 to a
`Host` that is not the device's own and 403 to a request a browser marks
`Sec-Fetch-Site: cross-site`, and it takes the caller's identity from WhoIs on
the connection, never from a header.

`Bindings` ties each untagged device (keyed by its stable node ID, not its
login) to the first endpoint ID it connected with; a later endpoint ID from
the same device is refused. Tagged devices are admitted by tag.

`Admit` also refuses a login with a `+` or a character outside letters,
digits, `.`, `_` and `-`; a device with neither a user nor a tag, as a Funnel
connection would be; and a device shared in from another tailnet unless its
exact login is listed. Nothing in this module opens a Funnel listener, and a
test fails if anything does.

## Pods

`StartPod` brings up a device that cannot log in through a URL. It reads an
auth key from a file that other users cannot read, joins as an ephemeral
device with its state in memory, and shuts down unless the device came up
with the required tag, which a user-owned key would not give it. Create the
key in the admin console as reusable, ephemeral, pre-approved and tagged, and
mount it from a Kubernetes Secret. A credential in the environment is still
refused.

## Command

`cmd/irohtailnet-echo` is an echo server and client. Each run is its own
tailnet device; the machine does not need Tailscale installed.

```sh
go run ./cmd/irohtailnet-echo listen -allow you@example.com
# prints a login URL on first run, then the dial command:
go run ./cmd/irohtailnet-echo dial -allow you@example.com -id <id> -peer 100.x.y.z:7447
```

It never takes an auth key and refuses to start if `TS_AUTHKEY`,
`TS_AUTH_KEY` or `TS_CLIENT_SECRET` is set. The state directory holds the
device's node key.

## Tests

The tests need no account and no network. They run a tailnet inside the
process (tailscale.com's `testcontrol`, a DERP server and a STUN responder on
loopback) and check that:

- two tsnet devices echo to each other over iroh;
- the endpoint has no host socket, no relay, no net_report, and advertises
  only tailnet custom addresses;
- a plain iroh endpoint cannot connect, even when handed the tailnet ip:port
  as a direct address;
- a tailnet device whose login is not on the allowlist is refused.
- a laptop-like device (a login) and a pod-like device (an auth key file,
  ephemeral, tagged) find each other through the directory and talk by
  endpoint ID; a device not on the allowlist is neither listed nor admitted;
  a second endpoint ID from a bound device is refused;
- a pod whose device comes up untagged is refused.

The module requires Go 1.27.4, which tailscale.com v1.106.1 needs.
