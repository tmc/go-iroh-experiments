# idliroh

Watchable in-memory key-value store defined in `iroh-protocol/0` with `irohidl`
(ALPN `tmc/idliroh/0`), exercising all four RPC kinds over
[github.com/tmc/go-iroh](https://github.com/tmc/go-iroh):

- Unary: `Put`, `Get`
- Server-streaming: `Watch`
- Client-streaming: `BatchPut`
- Bidirectional streaming: `Sync`

## Layout

- `protocol.iroh` — canonical `iroh-protocol/0` schema
- `protocol.iroh.txt` — executable Go/Rust codec and 2×2 interop conformance contract
- `proto/` — generated Go bindings and `generate.go`
- `rust/` — generated Rust crate (`idliroh-proto`)
- `server.go`, `server_test.go` — thread-safe in-memory `Store` implementing `proto.Handler` and loopback `iroh.Endpoint` + `iroh.Router` tests

## Regenerate and verify

```sh
irohidl fmt -w protocol.iroh
irohidl gen go protocol.iroh proto
irohidl gen rust protocol.iroh rust

irohidl gen --check go protocol.iroh proto
irohidl gen --check rust protocol.iroh rust
irohidl test --require-rust protocol.iroh.txt
```

## Test

```sh
go test -race ./...
cargo test --offline --manifest-path rust/Cargo.toml
```
