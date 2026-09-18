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

Both modes need a reachable relay server.

```sh
# The relay-to-direct upgrade a connection performs by itself.
go run ./cmd/path-migration-probe -mode upgrade \
  -jsonl ~/tmp/directpath-measure/upgrade.jsonl \
  -summary-json ~/tmp/directpath-measure/upgrade.json

# A direct path that stops delivering packets.
go run ./cmd/path-migration-probe -mode blackhole -relay-hold 45s \
  -jsonl ~/tmp/directpath-measure/blackhole.jsonl
```

`upgrade` binds two endpoints with their IP transports and a relay, dials
relay-first, and watches the connection choose a direct path.

`blackhole` binds two endpoints whose only direct link is a custom UDP
transport on loopback, waits for that path to be selected, then drops every
packet on the client's side of it. Reported sends still succeed, so the peer
sees a silent path rather than a local error.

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

### direct blackholed (`-mode blackhole`, two runs)

No migration occurred. This is the headline result.

| run | hold | PTOs | outcome |
|-----|------|------|---------|
| 1 | 90 s | 10 | connection closed 30.0 s after the blackhole |
| 2 | 45 s | 10 | connection closed 30.0 s after the blackhole |

The selected path stayed `direct` for the whole blackhole. Ten probe timeouts
fired, then the connection died with `timeout: no recent network activity`
exactly 30.0 s after the first dropped packet, in both runs. It never fell
back to the relay.

The cause is visible in the path snapshots: once a direct path validates, the
relay path leaves `Conn.Paths()` entirely. With the custom transport as the
only direct link there is exactly one path for the connection's whole life,
so there is nothing to migrate to. With IP transports the connection holds
three paths at once — one relayed and two direct — but the relayed one is
dropped as soon as a direct path is selected, giving the same result under
failure.

For a `raftiroh` adapter this reframes the question. A direct-path failure is
not a 2-second migration to absorb; at this revision it is a 30-second
outage ending in a closed connection. An election timeout cannot ride it out,
and reconnection, not migration, is what the adapter has to handle.

## Build

`directpath` needs `iroh.PacketTransport`, which is on go-iroh's unreleased
`custom-transports` branch, and these measurements need `ConnStats.PTOs` and
`SpuriousLosses`, which landed on `main` after that branch forked. No single
published go-iroh has both. The runs above used a local worktree at v0.2.1
with `custom-transports` commit 96e33b39 cherry-picked onto it, selected
through the module's ignored `go.work`.
