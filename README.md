# go-iroh-experiments

Experimental modules built on [github.com/tmc/go-iroh](https://github.com/tmc/go-iroh).
Each experiment is its own Go module so its dependencies stay isolated and it
can be released independently.

Several modules are clean-room Go ports of the corresponding Rust
[iroh-experiments](https://github.com/n0-computer/iroh-experiments) subprojects,
targeting wire compatibility. Others are original experiments that explore what
go-iroh enables.

## Ports of Rust iroh-experiments

| Module | Purpose |
|---|---|
| `pkarrnaming` | content naming published and resolved over the pkarr relay transport |
| `contentdiscovery` | tracker overlay for announcing and finding content providers (ALPN `n0/tracker/1`) |
| `s3baostore` | iroh-blobs provider backed by a remote S3/HTTP object store |
| `dagsync` | IPLD DAG synchronization over iroh (ALPN `DAG_SYNC/1`) |

## Original experiments

| Module | Purpose |
|---|---|
| `agreementiroh` | toy Algorand over iroh: stake-weighted VRF sortition draws a committee that runs BA* over gossip to agree on `tlogiroh` checkpoints |
| `directpath` | direct-only QUIC path probe for cross-host and dual-stack go-iroh validation |
| `dtrain` | distributed-training collectives (AllReduce, broadcast, barrier) over a gossip group (ALPN `/dtrain/1`) |
| `enclaveiroh` | custody an iroh endpoint's identity in the Apple Secure Enclave inside a hardened process |
| `goproxyiroh` | serve the Go module proxy protocol from an iroh swarm with upstream fallback to `proxy.golang.org` |
| `grpciroh` | run unmodified gRPC services over an iroh QUIC connection (ALPN `grpc/iroh/1`) |
| `idliroh` | `irohidl`-defined watchable KV store exercising unary, server-stream, client-stream, and bidi RPCs across Go and Rust (ALPN `tmc/idliroh/0`) |
| `irohtailnet` | an iroh endpoint reachable only over a Tailscale tailnet: a tsnet custom transport, no host socket, and a WhoIs allowlist on every handshake |
| `k8speers` | Kubernetes peer discovery with no API access: a StatefulSet seed behind a headless Service, gossip membership from signed announcements |
| `mlsiroh` | MLS delivery and authentication over iroh: leaf credentials bind signing keys to endpoints (ALPN `mlsiroh/ds/1`) |
| `notaryiroh` | peer-to-peer replication of the macOS software-trust pipeline (`codesign`, `notarytool`, `stapler`, Gatekeeper, revocation) over iroh |
| `sigstoreiroh` | mirror and serve a C2SP `tlog-tiles` transparency log (default Rekor v2) from an iroh swarm |
| `sortitioniroh` | verifiable committee selection over iroh via a roster-VRF beacon and deterministic epoch draws |
| `sumdbiroh` | decentralized `sum.golang.org` mirror and tile cache over iroh |
| `timeiroh` | decentralized swarm clocks over iroh, pinning wall-clock and log time together |
| `tlogiroh` | distributed transparency log: sumdb/tlog tiles as iroh blobs, gossiped note-signed checkpoints, witness K-of-N cosigning |
| `torrentiroh` | swarm an iroh collection from partial peers using fixed-size blob pieces, BLAKE3 manifests, and magnet URIs |
| `wasmrelay` | browser (js/wasm) relay-only demos, including a cross-tab gossip chat |
| `x402iroh` | x402-paid HTTP over iroh: endpoint keys authorize payments on an `iroh:ed25519` network (ALPN `x402/iroh/1`) |
| `xetstore` | serve HuggingFace/Xet files as iroh blobs via BAO outboards over HTTP range requests |

Each module has its own `README.md` and package docs.

## Graduated projects

- [github.com/tmc/irciroh](https://github.com/tmc/irciroh) — serverless IRC over iroh gossip with MLS-sealed channels, local IRC bridge, and MCP server
- [github.com/tmc/ssh-iroh](https://github.com/tmc/ssh-iroh) — SSH over iroh with OpenSSH `ProxyCommand` and iOS `gomobile` support

## Use

Each module is independent. To use one:

```sh
go get github.com/tmc/go-iroh-experiments/pkarrnaming
```

Modules declare Go 1.26, except `mlsiroh`, which declares Go 1.27, and
`irohtailnet`, which declares Go 1.27.4 because tailscale.com requires it.

## Development

A `go.work` file ties the modules together for local development against a
checkout of `go-iroh`. It is intentionally not committed, since it carries a
local `replace` directive. Create it locally with:

```sh
go work init ./agreementiroh ./contentdiscovery ./dagsync \
    ./directpath ./dtrain ./enclaveiroh ./goproxyiroh ./grpciroh ./idliroh \
    ./irohtailnet ./k8speers ./mlsiroh ./notaryiroh ./pkarrnaming \
    ./s3baostore ./sigstoreiroh ./sortitioniroh ./sumdbiroh ./timeiroh \
    ./tlogiroh ./torrentiroh ./wasmrelay ./x402iroh ./xetstore
go work edit -replace github.com/tmc/go-iroh=../go-iroh   # optional, for local go-iroh work
go work edit -replace github.com/tmc/x402=../x402         # optional, for local x402 work
```

Run a module's tests from inside its directory:

```sh
cd pkarrnaming && go test ./...
```

## License

go-iroh-experiments is licensed under the MIT License. See [LICENSE](./LICENSE).
