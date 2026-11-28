// Package grpciroh runs gRPC over iroh QUIC connections authenticated by
// Ed25519 EndpointID (RFC 7250 raw public keys), with no certificate authority.
//
// # Server
//
// Bind an iroh endpoint with [ALPN], create a listener with [Listen] (or
// [iroh.Endpoint.ListenStreams]), and pass [NewCredentials] to [grpc.NewServer]:
//
//	ep, err := iroh.Bind(ctx,
//		iroh.WithALPNs(grpciroh.ALPN),
//		grpciroh.WithPreferPQ(),
//		grpciroh.WithAllowlist(allowedPeerID),
//	)
//	lis, err := grpciroh.Listen(ep)
//	srv := grpc.NewServer(
//		grpc.Creds(grpciroh.NewCredentials()),
//		grpc.UnaryInterceptor(grpciroh.UnaryAllowlistInterceptor(allowedPeerID)),
//		grpc.StreamInterceptor(grpciroh.StreamAllowlistInterceptor(allowedPeerID)),
//	)
//	srv.Serve(lis)
//
// Inside an RPC handler, call [PeerIDFromContext] or [AuthInfoFromContext] to
// inspect the verified remote [key.EndpointID].
//
// # Client
//
// Use [EndpointDialOptions] with an iroh:// target for endpoint-backed dialing,
// connection pooling, and automatic reconnection:
//
//	cc, err := grpc.NewClient("iroh://"+serverID.String(), grpciroh.EndpointDialOptions(ep)...)
//
// When the caller already owns an [*iroh.Conn], [DialOptions] and [NewClient]
// attach gRPC directly to that connection.
package grpciroh
