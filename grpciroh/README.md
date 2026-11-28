# grpciroh

`grpciroh` runs unmodified gRPC services over iroh QUIC connections (`ALPN = "grpc/iroh/1"`) authenticated by Ed25519 `EndpointID` (RFC 7250 raw public keys), with no certificate authority.

## Features

- **`iroh://` resolver & pooled dialer**: Dial `iroh://<endpoint-id>` (with optional `?addr=<ip:port>&relay=<url>` hints or `iroh.AddressLookupServices`) via `EndpointDialOptions` / `NewEndpointDialer`. Pools one `*iroh.Conn` per peer and reconnects transparently if the underlying QUIC connection drops.
- **EndpointID transport credentials & interceptors**: `NewCredentials()` extracts the verified remote `key.EndpointID`, `Used0RTT`, and `KeyExchangeGroup` into `AuthInfo`, accessible in handlers via `PeerIDFromContext(ctx)` and `AuthInfoFromContext(ctx)`. `UnaryAllowlistInterceptor` and `StreamAllowlistInterceptor` enforce per-RPC peer allowlists (`codes.PermissionDenied`).
- **Pre-handshake & transport hardening (`go-iroh v0.5.1`)**:
  - `WithAllowlist(ids...)` / `AllowlistHook` rejects unauthorized peers at handshake completion via `iroh.RejectHandshake` before any gRPC stream is accepted.
  - `Listen(ep, WithIncomingFilter(IncomingAddrFilter(...)))` rejects disallowed remote addresses pre-handshake via `iroh.RouterConfig.IncomingFilter`.
  - `WithPreferPQ()` enables hybrid post-quantum key exchange (`X25519MLKEM768`) with classical fallback.
  - `With0RTT()` (client) and `WithListen0RTT()` (server) enable 0-RTT TLS 1.3 session resumption via `iroh`'s `SessionCache` while still waiting for handshake verification before exposing `PeerIDFromContext`.

## Usage

Server:

```go
ep, err := iroh.Bind(ctx,
	iroh.WithALPNs(grpciroh.ALPN),
	grpciroh.WithPreferPQ(),
	grpciroh.WithAllowlist(allowedPeerID),
)
lis, err := grpciroh.Listen(ep)
srv := grpc.NewServer(
	grpc.Creds(grpciroh.NewCredentials()),
	grpc.UnaryInterceptor(grpciroh.UnaryAllowlistInterceptor(allowedPeerID)),
	grpc.StreamInterceptor(grpciroh.StreamAllowlistInterceptor(allowedPeerID)),
)
greeterpb.RegisterGreeterServer(srv, myServer{})
srv.Serve(lis)
```

Client:

```go
dialer := grpciroh.NewEndpointDialer(clientEP)
defer dialer.Close()

cc, err := grpc.NewClient("iroh://"+serverID.String(), dialer.DialOptions()...)
```

Existing callers that already own an `*iroh.Conn` can continue using `DialOptions(conn)` or `NewClient(conn, target)`.

## Benchmarks

Measured with `go test -run=^$ -bench=. -benchmem -benchtime=1s ./...` on Apple M4 Max (`darwin/arm64`, Go 1.26, `go-iroh v0.5.1`, IPv6 loopback):

| Benchmark | ns/op | Throughput | B/op | allocs/op |
|---|---:|---:|---:|---:|
| `BenchmarkUnaryIroh` | 129,627 | — | 10,769 | 201 |
| `BenchmarkUnaryIrohPQ` (`X25519MLKEM768`) | 136,138 | — | 10,776 | 201 |
| `BenchmarkUnaryLoopbackTCP` | 131,396 | — | 10,652 | 201 |
| `BenchmarkUnaryLoopbackTLS` (TLS 1.3 Ed25519) | 130,934 | — | 10,669 | 201 |
| `BenchmarkUnaryPayload64KBIroh` (128 KiB RT) | 1,179,590 | 111.12 MB/s | 374,788 | 254 |
| `BenchmarkUnaryPayload64KBLoopbackTCP` (128 KiB RT) | 373,726 | 350.72 MB/s | 325,169 | 241 |
| `BenchmarkUnaryPayload64KBLoopbackTLS` (128 KiB RT) | 351,145 | 373.27 MB/s | 339,940 | 241 |

Small unary RPC latency matches loopback TCP/TLS (~130 µs/op), with negligible overhead for post-quantum key exchange. Bulk 64 KiB round-trips run at ~111 MB/s over user-space QUIC vs ~350–373 MB/s over kernel loopback TCP/TLS.

See [`cmd/grpc-iroh-demo`](./cmd/grpc-iroh-demo) for a runnable CLI demo.

```sh
go get github.com/tmc/go-iroh-experiments/grpciroh
```
