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
| `h3iroh` | HTTP/3 connection adapter over an iroh connection |

## Original experiments

| Module | Purpose |
|---|---|
| `agreementiroh` | toy Algorand over iroh: stake-weighted VRF sortition draws a committee that runs BA* over gossip to agree on `tlogiroh` checkpoints |
| `bountyiroh` | signed, content-addressed contract and event vocabulary for public research bounties |
| `directpath` | direct-only QUIC path probe for cross-host and dual-stack go-iroh validation |
| `dtrain` | distributed-training collectives (AllReduce, broadcast, barrier) over a gossip group (ALPN `/dtrain/1`) |
| `enclaveiroh` | custody an iroh endpoint's identity in the Apple Secure Enclave inside a hardened process |
| `goproxyiroh` | serve the Go module proxy protocol from an iroh swarm with upstream fallback to `proxy.golang.org` |
| `grpciroh` | run unmodified gRPC services over an iroh QUIC connection (ALPN `grpc/iroh/1`) |
| `irciroh` | serverless IRC: channels are gossip swarms, sealed channels are MLS groups, and a local bridge serves unmodified IRC clients |
| `mlsiroh` | MLS delivery and authentication over iroh: leaf credentials bind signing keys to endpoints (ALPN `mlsiroh/ds/1`) |
| `notaryiroh` | peer-to-peer replication of the macOS software-trust pipeline (`codesign`, `notarytool`, `stapler`, Gatekeeper, revocation) over iroh |
| `sigstoreiroh` | mirror and serve a C2SP `tlog-tiles` transparency log (default Rekor v2) from an iroh swarm |
| `sortitioniroh` | verifiable committee selection over iroh via a roster-VRF beacon and deterministic epoch draws |
| `sumdbiroh` | design document for hosting the Go checksum database on iroh (design only, no `go.mod` yet) |
| `timeiroh` | decentralized swarm clocks over iroh, pinning wall-clock and log time together |
| `tlogiroh` | distributed transparency log: sumdb/tlog tiles as iroh blobs, gossiped note-signed checkpoints, witness K-of-N cosigning |
| `torrentiroh` | swarm an iroh collection from partial peers using fixed-size blob pieces, BLAKE3 manifests, and magnet URIs |
| `wasmrelay` | browser (js/wasm) relay-only demos, including a cross-tab gossip chat |
| `x402iroh` | x402-paid HTTP over iroh: endpoint keys authorize payments on an `iroh:ed25519` network (ALPN `x402/iroh/1`) |
| `xetstore` | serve HuggingFace/Xet files as iroh blobs via BAO outboards over HTTP range requests |

Each module has its own `README.md` and package docs.

## Use

Each module is independent. To use one:

```sh
go get github.com/tmc/go-iroh-experiments/pkarrnaming
```

Modules declare Go 1.26, except `irciroh` and `mlsiroh`, which declare Go 1.27.

## Development

A `go.work` file ties the modules together for local development against a
checkout of `go-iroh`. It is intentionally not committed, since it carries a
local `replace` directive. Create it locally with:

```sh
go work init ./agreementiroh ./bountyiroh ./contentdiscovery ./dagsync \
    ./directpath ./dtrain ./enclaveiroh ./goproxyiroh ./grpciroh ./h3iroh \
    ./irciroh ./mlsiroh ./notaryiroh ./pkarrnaming \
    ./s3baostore ./sigstoreiroh ./sortitioniroh ./timeiroh ./tlogiroh \
    ./torrentiroh ./wasmrelay ./x402iroh ./xetstore
go work edit -replace github.com/tmc/go-iroh=../go-iroh   # optional, for local go-iroh work
go work edit -replace github.com/tmc/x402=../x402         # optional, for local x402 work
```

Run a module's tests from inside its directory:

```sh
cd pkarrnaming && go test ./...
```

## License

go-iroh-experiments is licensed under the MIT License. See [LICENSE](./LICENSE).
