# directpath

`directpath` is a small direct-path probe for go-iroh experiments. It does not
use relays and reports the QUIC path selected for an iroh connection.

Use it to separate three cases:

- the peer has no usable direct address candidate;
- a bind family/address cannot receive inbound UDP;
- the connection succeeds but selects an unexpected path.

## Inspect local candidates

```sh
go run ./cmd/directpath-probe inspect
```

The output lists interface addresses and marks IPv4, IPv6, loopback,
link-local, and Tailscale-style candidates.

## Direct-link inventory and renegotiation

`link-renegotiate` inventories AWDL and Thunderbolt Bridge interfaces. It
always reports RDMA as `unmeasured`: this experiment deliberately has no RDMA
data-path backend and therefore does not claim that an RDMA interface can send
iroh packets.

```sh
go run ./cmd/link-renegotiate inspect
go run ./cmd/link-renegotiate simulate
```

`simulate` is a deterministic control-plane demonstration of automatic
AWDL-to-Thunderbolt-to-RDMA selection. It is not a hardware proof. For a
two-host control-plane run, have the peer write an `inspect` result to a file
and watch it:

```sh
go run ./cmd/link-renegotiate inspect > peer-inventory.json
go run ./cmd/link-renegotiate watch -remote peer-inventory.json
```

`watch` re-inventories the local host and emits a JSON selection only when the
best mutually available link changes. A real RDMA path should provide an
`iroh.PacketTransport`, call `Endpoint.RefreshAddr` when its candidates
change, and separately prove packet exchange.

## Custom UDP link path

`custom-link-demo` moves a fresh 1 MiB payload through an
`iroh.PacketTransport` while IP and relay endpoint transports are disabled.
It writes a durable record containing the payload hash, selected custom path,
and verdict. On Darwin it binds ordinary UDP to the requested AWDL or
Thunderbolt Bridge interface at socket creation. It does not implement RDMA.

Until the `custom-transports` branch is available as a published go-iroh
version, create an ignored local `go.work` that includes this module and that
branch. The development worktree already has one.

On the receiving host, select the real interface address and an evidence
directory outside `/tmp`:

```sh
go run ./cmd/custom-link-demo listen \
  -kind awdl \
  -interface awdl0 \
  -bind '[fe80::1%awdl0]:0' \
  -evidence-dir ~/directpath-evidence/listen
```

The first JSON record contains `endpoint_id` and `custom_address`. On the
dialing host, use those exact values and bind its own address on the same link:

```sh
go run ./cmd/custom-link-demo dial \
  -kind awdl \
  -interface awdl0 \
  -bind '[fe80::2%awdl0]:0' \
  -peer-id <endpoint_id> \
  -peer-addr <custom_address> \
  -evidence-dir ~/directpath-evidence/dial
```

Use `-kind thunderbolt -interface bridge0` with concrete Thunderbolt Bridge
addresses for that case. A `PASS` requires a completed authenticated handshake, the received
SHA-256 acknowledgement, and a selected custom path; otherwise the command
exits nonzero after recording `FAIL`.
`-kind rdma` reports `UNMEASURED`, because there is no RDMA PacketTransport.

The loopback integration test is only a custom-transport API proof. It is not
evidence of an AWDL or Thunderbolt physical route. For a physical run, retain
the route and interface gates described in the custom-transport specification.

`LinkController` is the programmatic renegotiation hook. Give it the local and
authenticated peer inventories, an endpoint, and its `UDPTransports`; it
applies the preferred mutual class and calls `Endpoint.RefreshAddr` when the
advertised custom address set changes. It deliberately does not exchange
inventories itself. `RequestAndApply` and `ReplyAndApply` provide the matching
run/challenge-bound exchange for an authenticated Iroh stream, rejecting a
peer that reports a different selected class.

## Local peer TUI

`directpath-tui` is the multi-host operator surface for the custom transport
experiment. Run the same command on each participating host. It uses local
multicast only to discover public custom-address offers; the resulting Iroh
stream remains authenticated and disables both ordinary IP and relay endpoint
transports. Each unordered peer pair is tested once by its lexically lower
process node. A host runs one measurement at a time, avoiding accidental
contention in the displayed bandwidth. The screen reports every peer's
selected custom link, progress, and a rolling throughput estimate. Press `r`
followed by Enter to start a new run.

On macOS, the network-facing commands start through MacGo before opening any
socket. MacGo supplies a stable development app identity and Local Network
usage description, so macOS can associate its permission decision with the
directpath command rather than an ephemeral `go run` binary. This does not
change Iroh endpoint identity or add a transport dependency on `tmc/apple`.

```sh
go run ./cmd/example/directpath-tui \
  -bytes $((32 << 20)) \
  -evidence-dir ~/tmp/directpath-tui
```

Each completed send and receive writes an immutable JSON record. A `PASS`
requires the peer's acknowledged byte count and a selected custom path. An
unavailable or failed path stays visible as such; in particular, the TUI
reports RDMA as `UNMEASURED` until an RDMA `PacketTransport` is supplied.

To include an ordinary-LAN peer such as a DGX, pass each host's own concrete
LAN address with `-local-bind`. `local` is deliberately less preferred than
Thunderbolt and AWDL, so Mac-to-Mac measurements continue to use their best
direct link while Mac-to-DGX measurements use the shared LAN.

```sh
go run ./cmd/example/directpath-tui \
  -local-bind <this-host-lan-ip>:0 \
  -evidence-dir ~/tmp/directpath-tui
```

When multicast or broadcast discovery cannot span the participating networks,
pass the other hosts' MagicDNS names with `-tailscale-peers`. Tailscale carries
only the small, unauthenticated discovery advertisements. It is not added to
the Iroh endpoint address and it is never a throughput-test data path.

```sh
go run ./cmd/example/directpath-tui \
  -local-bind <this-host-lan-ip>:0 \
  -tailscale-peers macbook-pro-m3.basilisk-royal.ts.net,spark-31db.basilisk-royal.ts.net \
  -evidence-dir ~/tmp/directpath-tui
```

An application relay is a separate experiment: a connected Iroh node does not
automatically forward for other endpoint pairs. A relay-hop result must be
recorded separately from an AWDL, Thunderbolt, RDMA, or LAN result.

`application-relay-demo` makes that boundary executable. Start `target` on C,
copy its printed endpoint ID and IP to `relay` on B, then copy B's printed
coordinates to `client` on A. The client reports only
`route=application-relay`; it does not claim a direct selected link.

```sh
# C
go run ./cmd/application-relay-demo -mode target -bind <c-ip>:45601

# B, using C's printed coordinates
go run ./cmd/application-relay-demo -mode relay -bind <b-ip>:45602 \
  -peer-id <c-id> -peer-ip <c-ip>:45601

# A, using B's printed coordinates
go run ./cmd/application-relay-demo -mode client -bind <a-ip>:45603 \
  -peer-id <b-id> -peer-ip <b-ip>:45602
```

The DGX is not an AWDL peer, and it remains `RDMA UNMEASURED` unless it and the
application have a real RDMA `PacketTransport`. The LAN result is a separate
custom-UDP measurement, not evidence of an RDMA transfer.

## Two-host direct echo

On the receiving host:

```sh
go run ./cmd/directpath-probe listen -bind :0
```

Copy the printed `id` and `addr` fields. On the dialing host:

```sh
go run ./cmd/directpath-probe dial -peer-id <id> -peer-ip <addr> -n 1048576
```

`dial` prints local/remote socket addresses, connection statistics, and each
known path with `selected`, `validated`, `relayed`, address, RTT, and bytes.
For a direct-path proof, the selected path should be `validated=true` and
`relayed=false`.

On macOS firewall-gated hosts, use this as the minimal reproduction: if the
listener prints a reachable Tailscale address but `dial` times out before the
listener logs an accepted connection, inbound UDP is being dropped before
go-iroh can validate a path.

## Two-host direct-path upgrade with relay coordination

`twobox-directpath` is the relay-enabled complement to the probe: the client
dials with relay coordination available, so it checks that a connection
upgrades to a validated direct path even when a relay fallback exists, and it
measures stream throughput on the selected path.

On the receiving host:

```sh
go run ./cmd/twobox-directpath -mode server -bind <host>:0
```

Copy the printed endpoint id and address. On the dialing host:

```sh
go run ./cmd/twobox-directpath -mode client -id <id> -peer <host:port> -bytes 2500000
```

The client reports each path with selected/validated/relayed flags and the
achieved throughput. Pass `-relay=false` to forbid the relay fallback
entirely, which turns it into a stricter version of the probe's `dial`.

## Path migration measurement

`path-migration-probe` measures what a path migration costs a
latency-sensitive protocol: the RTT excursion, how long it lasts, and how many
probe-timeout alarms fire during it. `PathWatcher` samples `WatchPaths` and
`Stats` together and `Summarize` reduces the stream to one record per forced
transition.

```sh
go run ./cmd/path-migration-probe -mode upgrade
go run ./cmd/path-migration-probe -mode blackhole -relay-hold 45s
```

See `cmd/path-migration-probe/README.md` for the measured numbers: the
relay-to-direct upgrade costs a 2.1 s RTT excursion and 2 PTOs, and a
connection whose only path is blackholed closes 30.0 s later after 10 PTOs.
The cost of migrating a multi-path connection off a dead direct path is not
measured; that README says why.
