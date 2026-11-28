# goproxyiroh

`goproxyiroh` serves the Go module proxy protocol from a swarm of peers. An
unmodified `go` command points `GOPROXY` at a local gateway; the gateway
answers from the swarm when it can, falls back to `https://proxy.golang.org`
when it cannot, and publishes everything it fetched upstream, so the next
gateway does not need upstream at all.

Integrity is unchanged. The `go` command verifies every zip and `go.mod`
against `go.sum` or the checksum database, so a proxy — this one included —
is trusted for availability, not integrity. iroh narrows even that: module
files are content-addressed blobs that a gateway verifies against the hash
it asked for, and the only thing a peer can lie about is the mapping from a
module version to a bundle hash. Module versions are immutable, so a mapping
the `go` command has verified once holds forever.

The pieces:

- the three files of one version (`.info`, `.mod`, `.zip`) are separate
  content-addressed blobs, tied together by a `Bundle`: a hash sequence blob
  of exactly those three hashes. Keeping them apart lets the `.mod`-only
  requests of minimal version selection skip the zip.
- one iroh doc namespace is the shared index, under prefix-free keys
  `m/<module>/@v/<version>/b` whose value is the bundle hash. Every gateway
  is a writer, with its own author key.
- `list` and `@latest` are derived, not stored: `List` and `Latest` apply
  the `go` command's own rules to the versions the index holds.
- new versions are announced on a gossip topic derived from the namespace.
  An announcement is a latency hint; doc sync remains authoritative.

Run the two-gateway flow — gateway A fills the swarm from its upstream,
gateway B serves the same bytes with an upstream that fails every request —
and the acceptance test that builds a module with the real `go` command
through gateway B:

```sh
go test -run 'TestNetworkTwoGateways|TestGoCommand' -v
```

## cmd/goproxy-iroh

```sh
# terminal 1: start a swarm with a 1 GiB LRU disk cache and LAN mDNS discovery
goproxy-iroh serve -store ~/.cache/goproxy-iroh -max-bytes 1073741824 -mdns

# terminal 2: join as a read-write peer using the swarm ticket
goproxy-iroh serve -listen 127.0.0.1:8091 -ticket <ticket> -mdns

# ask a running gateway for a write ticket or a read-only mirror ticket
goproxy-iroh ticket
goproxy-iroh ticket -readonly

# join as a read-only mirror (fetches and verifies modules without write access)
goproxy-iroh serve -listen 127.0.0.1:8092 -ticket <readonly-ticket> -offline

# publish versions into a swarm without serving HTTP
goproxy-iroh push -ticket <ticket> golang.org/x/mod@v0.38.0
```

Then, against any gateway:

```sh
GOPROXY=http://127.0.0.1:8090 go mod download
```

Key flags and capabilities:

- `-mdns`: advertises and resolves peers on the local network via `go-iroh/iroh/mdns`.
- `-max-bytes`: bounds on-disk blob storage (`-store`) with an LRU cache (`NewCache`) that untags evicted blobs and runs `blobs.FSStore.GC`.
- `ticket -readonly` / `Node.ReadOnlyTicket`: issues a read-only capability (`NewReadOnlyNode`) so mirrors can sync and verify modules without write access to the index.
- Verified chunked & parallel fetches: `PeerBlobGetter` uses `blobs.DownloadBlobChunks` for small blobs (1 RTT) and `blobs.DownloadBlobParallel` across available peers for larger blobs such as module zips.
- `-offline`: serves the swarm alone without contacting upstream.

## Benchmarks

Measured on `darwin/arm64` (Apple M4 Max) with `go test -run=^$ -bench=. -benchtime=1s -benchmem ./...`:

```text
BenchmarkGatewayCacheHit/mod-16                  440241       4722 ns/op     7.20 MB/s     2040 B/op     28 allocs/op
BenchmarkGatewayCacheHit/zip_304KiB-16            10000     171382 ns/op  1816.38 MB/s   624543 B/op     29 allocs/op
BenchmarkPeerBlobGetterWarmP2P/small_512B-16       4954     350594 ns/op     1.46 MB/s    16382 B/op     92 allocs/op
BenchmarkPeerBlobGetterWarmP2P/zip_512KiB-16        100   13391820 ns/op    39.15 MB/s  3187868 B/op    835 allocs/op
```

Deliberate non-goals for this experiment: serving the checksum database
(`/sumdb/` is passed through to the upstream proxy), private-module
authentication, `GOPROXY` lists with `,` or `|` fallbacks, and streaming
responses. See `doc.go`.

## Deviations from SPEC.md

- **A gateway serves its swarm ticket at `/@ticket`.** The spec asks for
  `goproxy-iroh ticket` to "print the doc ticket of a running gateway"
  without saying how the command reaches it. The path cannot collide with
  the proxy protocol, since a module path may not contain `@`.
- **Ticket capability.** The spec says any gateway may write to the index.
  That requires the namespace secret, so a swarm ticket carries a write
  capability, not the read capability a single-writer log would hand out.
- **`list` always consults the upstream proxy when the gateway has one**,
  even when the swarm can answer, so that versions published since the last
  sync are not missed. A gateway whose upstream is unreachable logs the
  failure and serves the swarm's versions alone, and the network test
  asserts that its second gateway never fetched a *version file* upstream.
  `-offline` avoids the attempt entirely.
- **The `go` command test sets `GOSUMDB=off`** rather than the
  `GONOSUMDB`/`GONOSUMCHECK` the spec names: those variables are from an
  earlier toolchain and current ones ignore them.
- **A `.info` request for a branch name or revision is proxied upstream**
  and never indexed. Only a canonical version is immutable, so only a
  canonical version can be cached forever.
- **Blob storage on disk uses `blobs.FSStore`** from go-iroh; the spec's
  fallback of a minimal directory-of-blobs store in `internal/` was not
  needed.
