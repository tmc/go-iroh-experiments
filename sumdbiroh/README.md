# sumdbiroh

`sumdbiroh` is a verifying Go checksum database (`GOSUMDB`) mirror and local HTTP gateway backed by [go-iroh](https://github.com/tmc/go-iroh) (`blobs`, `gossip`, `endpointticket`, and `iroh/mdns`).

Unmodified `go` toolchains can point `GOSUMDB` at a local `sumdb-iroh` gateway and verify modules against `sum.golang.org` (or a custom sumdb) using content-addressed P2P tiles and lookups cached across peers, falling back to upstream HTTP only on cache miss.

## How it works

- **Exact `GOSUMDB` wire protocol**: `Gateway` wraps `golang.org/x/mod/sumdb.NewServer` to serve `/latest`, `/lookup/<mod>@<ver>`, and `/tile/8/<L>/<K>[.p/<W>]` (plus `/sumdb/<name>/...` for `GOPROXY` integration, `/@ticket`, and `/@status`).
- **Verify before storing**: Every signed checkpoint is checked with `golang.org/x/mod/sumdb/note`, every hash tile with `tlog.TileHashReader`, and every data tile record with `tlog.RecordHash` against the verified level-0 tile.
- **Equivocation detection**: Conflicting checkpoints at the same tree size or at overlapping sizes (checked via `tlog.ProveTree` + `tlog.CheckTree`) are rejected with `ErrEquivocation` (`*EquivocationError`).
- **Derived manifests & P2P sync**: Ingested trees produce a deterministic `Manifest` root (`blobs.HashSequence`) announced over `gossip`. Peers sync tiles directly over `blobs.ALPN` with zero trust in the serving peer.

## CLI usage

Start a local verifying gateway and iroh seeder:

```sh
go run ./cmd/sumdb-iroh serve -listen 127.0.0.1:8091 -mdns
```

Point `go` at it:

```sh
GOSUMDB="sum.golang.org http://127.0.0.1:8091" go mod download
```

Join a second peer using the first peer's ticket (optionally `-offline` to serve purely from iroh peers and local blobs):

```sh
TICKET=$(go run ./cmd/sumdb-iroh ticket -gateway http://127.0.0.1:8091)
go run ./cmd/sumdb-iroh serve -listen 127.0.0.1:8092 -ticket "$TICKET" -offline
```

Inspect status or run a verified lookup through the gateway:

```sh
go run ./cmd/sumdb-iroh status -gateway http://127.0.0.1:8091
go run ./cmd/sumdb-iroh verify -gateway http://127.0.0.1:8091 golang.org/x/mod@v0.20.0
```

## Testing

```sh
go vet ./...
go test -race -count=1 ./...
```

See [DESIGN.md](DESIGN.md) for the full design contract.
