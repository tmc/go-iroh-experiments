# path-migration-probe

What does a QUIC path migration cost a latency-sensitive protocol — a Raft
election timeout, say? This probe measures it: how large the RTT excursion is,
how long it lasts, and how many probe-timeout alarms fire during it.

It samples `iroh.Conn.WatchPaths` together with `iroh.Conn.Stats` and writes
one JSON object per observation, then summarizes each marked window. Every
sample records all four connection RTT estimates, every path's RTT, and the
change in `ConnStats.PTOs` and `ConnStats.SpuriousLosses` since the previous
sample. `SmoothedRTT` alone hides the excursion, and the cumulative counters
alone cannot be attributed to a window.

## Running

Every mode needs a reachable relay server.

```sh
# The relay-to-direct upgrade a connection performs by itself.
go run ./cmd/path-migration-probe -mode upgrade \
  -jsonl ~/tmp/directpath-measure/upgrade.jsonl \
  -summary-json ~/tmp/directpath-measure/upgrade.json

# A direct path that stops delivering packets.
go run ./cmd/path-migration-probe -mode blackhole -relay-hold 45s \
  -jsonl ~/tmp/directpath-measure/blackhole.jsonl

# An attempt to blackhole one path of a two-path connection. See
# "What the fallback mode could not measure" below before trusting it.
go run ./cmd/path-migration-probe -mode fallback -relay-only \
  -relay-hold 40s -timeout 300s \
  -jsonl ~/tmp/directpath-measure/fallback.jsonl
```

`upgrade` binds two endpoints with their IP transports and a relay, dials
relay-first, and watches the connection choose a direct path.

`blackhole` binds two endpoints whose only direct link is a custom UDP
transport on loopback, waits for that path to be selected, then drops every
packet on the client's side of it. Reported sends still succeed, so the peer
sees a silent path rather than a local error.

`fallback` binds two endpoints with their IP transports and a relay, pins a
loopback UDP forwarder the probe owns as the server's external address,
dials relay-only, waits for a direct path to be selected, and then stops
delivering packets through the forwarder. `-net-report` (default true) is
required: with net report off no direct path forms at all, even though the
pinned address is advertised and reachable.

## Measured

Collected 2026-09-18 on Darwin 25.6.0 (arm64), both endpoints in one process,
relay `https://aps1-1.relay.n0.iroh-canary.iroh.link./`, against the go-iroh
tree described under "Build" below. Traffic is a 64-byte request/response
every 5 ms; sampling interval 25 ms. Elevation factor 2, so "elevated" means
`LatestRTT` above twice the window's baseline `MinRTT`.

### relay to direct (`-mode upgrade`, three runs)

| run | detect | baseline MinRTT | peak LatestRTT | peak SmoothedRTT | elevated | PTOs |
|-----|--------|-----------------|----------------|------------------|----------|------|
| 1 | 2666.78 ms | 100.00 ms | 530.89 ms | 517.34 ms | 2075.28 ms (84 samples) | 2 |
| 2 | 2663.77 ms | 100.00 ms | 531.59 ms | 522.13 ms | 2074.79 ms (84 samples) | 2 |
| 3 | 2662.45 ms | 664.47 ms | 664.47 ms | 664.47 ms | 0.00 ms (0 samples) | 0 |

The connection selects the relay path first and switches to a direct path
2.66 s later, within 5 ms across three runs. In runs 1 and 2 the excursion
peaks at about 5.3x the relay baseline and stays above 2x for about 2.1 s.
Two PTOs fire per upgrade — not zero, so a Raft follower with an election
timeout near the relay RTT can lose an election to a path upgrade.

Run 3 is a baseline artifact, not a different migration: its first sample
caught a 664 ms handshake RTT, so the 2x threshold sat above every later
sample. The detect time is unaffected. Take the baseline from a settled
connection, not from the first sample, when comparing runs.

The relay path is **not** dropped when the direct path wins. Counting paths
per sample over the three runs:

| run | samples | 1 path | 2 paths | samples containing a relayed path | relayed path selected |
|-----|---------|--------|---------|-----------------------------------|-----------------------|
| 1 | 805 | 106 | 699 | 805 | 108 |
| 2 | 803 | 107 | 696 | 803 | 108 |
| 3 | 804 | 106 | 698 | 804 | 108 |

Every sample of every run contains a relayed path. After the upgrade it is
validated and unselected, and it stays that way for the rest of the run.

### direct blackholed, single-path connection (`-mode blackhole`, two runs)

| run | hold | PTOs | outcome |
|-----|------|------|---------|
| 1 | 90 s | 10 | connection closed 30.0 s after the blackhole |
| 2 | 45 s | 10 | connection closed 30.0 s after the blackhole |

Scope matters here, and it is narrower than it looks. In this mode the
connection has exactly **one** path for its whole life: the path-count
histogram over run 1 is `{1: 1403}`, and a relayed path appears in 0 of those
1403 samples. So what these runs measure is: *when a connection's only path
is blackholed, it dies 30.0 s later after 10 probe timeouts*, reproduced at
both a 45 s and a 90 s hold. They are **not** evidence that iroh declines to
fall back to an available relay — there was no relay path to fall back to.

The reason there is no relay path is in go-iroh's `registerConn`
(`iroh/endpoint.go`). The relay migration fallback is installed only when the
winning path is an IP address:

```go
if pathAddr.Kind() == socket.AddrIP {
    for _, u := range remoteAddr.RelayURLs() {
        m := e.sock.RelayMappedAddrFor(u, remote)
        qc.SetMigrationFallbackRemote(net.UDPAddrFromAddrPort(m.AddrPort()))
        break
    }
}
```

and the QUIC NAT traversal candidate set is seeded only from
`remoteAddr.IPAddrs()`. A custom transport's address is `socket.AddrCustom`,
so a connection established over one never gets a relay fallback, and a
connection established over the relay never gains a custom-transport path.
Both halves were checked: dialing the full address gives one custom path and
no relay path; dialing relay-only (`-mode blackhole -relay-only`) gives one
relay path and no direct path after 120 s.

### What the `fallback` mode could not measure

The decisive experiment — hold a validated relay path, kill only the selected
direct path, and see whether iroh reselects path 0 — is **not answered here**,
and the reason is itself a finding.

`fallback` pins a loopback UDP forwarder the probe owns as the server's
external address, so the probe can drop packets on the direct route without
touching either endpoint's socket. It works up to a point: a direct path
appears, its `PathInfo.Addr` is the forwarder's address, and it is selected.

```
forwarder before blackhole: to-server=26 to-peer=19 dropped=0
direct route blackholed
forwarder after blackhole:  to-server=26 to-peer=19 dropped=0
direct route restored
forwarder after recovery:   to-server=26 to-peer=19 dropped=0
```

Across a 40 s blackhole, **zero** datagrams reached the forwarder, its
counters did not advance, and the connection kept running on the selected
"direct" path at 0.11 ms minimum RTT with 0 PTOs. The forwarder carried 45
datagrams in total, all during hole punching. So `PathInfo.Addr` reports the
candidate address that created the path, not the address packets are being
sent to: after hole punching, traffic moved to the peers' real socket
addresses while the path kept reporting the pinned one. Blackholing the
advertised address therefore blackholes nothing. Reproduced twice.

That leaves no way, at this go-iroh revision and in this environment, to
blackhole one path of a multi-path connection from inside the process:

* a custom transport is the only hook that can drop an individual path's
  datagrams, and a custom-transport connection never gets a relay path
  (`registerConn`, above);
* an externally pinned address can be blackholed but is not where the
  packets go;
* with `-net-report=false` no direct path forms at all, so there is nothing
  to blackhole.

Doing it properly needs either an out-of-process packet filter between two
hosts, or a go-iroh test hook that can fail one path. **The cost of a
direct-to-relay migration under this build is therefore not measured.** Do
not infer it from the single-path blackhole numbers above.

## Build

`directpath` needs `iroh.PacketTransport`, which is on go-iroh's unreleased
`custom-transports` branch, and these measurements need `ConnStats.PTOs` and
`SpuriousLosses`, which landed on `main` after that branch forked. No single
published go-iroh has both. The runs above used a local worktree at
`~/tmp/go-iroh-directpath-measure`, branch `directpath-measure-base`: v0.2.1
with `custom-transports` commit 96e33b39 cherry-picked onto it, selected
through this module's ignored `go.work`.

That worktree is **dirty**: `internal/socket/custom_recv_test.go` carries an
uncommitted change adding `func (t *burstTransport) ID() uint64 { return 7 }`,
which the cherry-pick requires and the test file did not have. It is left
uncommitted on purpose so the cherry-pick stays a clean single commit, but it
means the dependency this measurement builds against is not reproducible from
git alone.
