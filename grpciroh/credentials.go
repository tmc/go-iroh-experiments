package grpciroh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/tmc/go-iroh/key"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// AuthInfo describes the authenticated iroh peer on a gRPC connection.
// Retrieve it inside an RPC handler with [AuthInfoFromContext] or
// [PeerIDFromContext].
type AuthInfo struct {
	// PeerID is the verified Ed25519 EndpointID of the remote peer.
	PeerID key.EndpointID
	// Used0RTT reports whether the underlying QUIC connection resumed with 0-RTT.
	Used0RTT bool
	// KeyExchangeGroup is the negotiated TLS 1.3 key-exchange group (for
	// example "X25519MLKEM768"), when available from the underlying connection.
	KeyExchangeGroup string
}

// AuthType implements [credentials.AuthInfo].
func (AuthInfo) AuthType() string { return "iroh" }

type peerIDConn interface {
	RemoteID() key.EndpointID
}

type earlyDataConn interface {
	Used0RTT() bool
}

type kexGroupConn interface {
	KeyExchangeGroup() string
}

type handshakeWaitConn interface {
	HandshakeComplete() <-chan struct{}
	ConnContext() context.Context
}

type transportCreds struct {
	serverName string
}

// NewCredentials returns [credentials.TransportCredentials] that extract the
// RFC 7250 Ed25519 EndpointID authenticated by the underlying iroh QUIC
// connection and expose it via [AuthInfo] and [PeerIDFromContext].
//
// Connections that do not carry a verified non-zero EndpointID are rejected.
func NewCredentials() credentials.TransportCredentials {
	return &transportCreds{}
}

func (c *transportCreds) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	pc, ok := rawConn.(peerIDConn)
	if !ok {
		return nil, nil, errors.New("grpciroh: client connection does not carry an iroh EndpointID")
	}
	id := pc.RemoteID()
	if id.IsZero() {
		return nil, nil, errors.New("grpciroh: client connection has zero remote EndpointID")
	}

	// Verify peer identity against the expected EndpointID when authority (or
	// serverName override) is an EndpointID.
	expected := c.serverName
	if expected == "" {
		expected = authority
	}
	if i := strings.IndexByte(expected, '?'); i >= 0 {
		expected = expected[:i]
	}
	if wantID, err := key.ParseEndpointID(expected); err == nil {
		if !id.Equal(wantID) {
			return nil, nil, fmt.Errorf("grpciroh: remote EndpointID %s does not match target %s", id.Short(), wantID.Short())
		}
	}

	return rawConn, extractAuthInfo(rawConn, id), nil
}

func (c *transportCreds) ServerHandshake(rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	// On 0-RTT accepted connections, wait for the TLS 1.3 RFC 7250 handshake to
	// complete before exposing the peer identity to gRPC handlers.
	if hw, ok := rawConn.(handshakeWaitConn); ok {
		select {
		case <-hw.HandshakeComplete():
		case <-hw.ConnContext().Done():
			return nil, nil, fmt.Errorf("grpciroh: connection closed before handshake completed: %w", hw.ConnContext().Err())
		}
	}

	pc, ok := rawConn.(peerIDConn)
	if !ok {
		return nil, nil, errors.New("grpciroh: server connection does not carry an iroh EndpointID")
	}
	id := pc.RemoteID()
	if id.IsZero() {
		return nil, nil, errors.New("grpciroh: server connection has zero remote EndpointID")
	}
	return rawConn, extractAuthInfo(rawConn, id), nil
}

func extractAuthInfo(rawConn net.Conn, id key.EndpointID) AuthInfo {
	info := AuthInfo{PeerID: id}
	if ec, ok := rawConn.(earlyDataConn); ok {
		info.Used0RTT = ec.Used0RTT()
	}
	if kc, ok := rawConn.(kexGroupConn); ok {
		info.KeyExchangeGroup = kc.KeyExchangeGroup()
	}
	return info
}

func (c *transportCreds) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{
		SecurityProtocol: "iroh-quic-rpk",
		SecurityVersion:  "tls1.3",
		ServerName:       c.serverName,
	}
}

func (c *transportCreds) Clone() credentials.TransportCredentials {
	return &transportCreds{serverName: c.serverName}
}

func (c *transportCreds) OverrideServerName(serverNameOverride string) error {
	c.serverName = serverNameOverride
	return nil
}

// AuthInfoFromContext extracts the [AuthInfo] attached to ctx by
// [NewCredentials].
func AuthInfoFromContext(ctx context.Context) (AuthInfo, bool) {
	p, ok := peer.FromContext(ctx)
	if !ok || p == nil {
		return AuthInfo{}, false
	}
	switch ai := p.AuthInfo.(type) {
	case AuthInfo:
		if ai.PeerID.IsZero() {
			return AuthInfo{}, false
		}
		return ai, true
	case *AuthInfo:
		if ai == nil || ai.PeerID.IsZero() {
			return AuthInfo{}, false
		}
		return *ai, true
	default:
		return AuthInfo{}, false
	}
}

// PeerIDFromContext returns the authenticated remote [key.EndpointID] from a
// gRPC server handler context. It requires the server to be configured with
// [NewCredentials].
func PeerIDFromContext(ctx context.Context) (key.EndpointID, bool) {
	ai, ok := AuthInfoFromContext(ctx)
	if !ok {
		return key.EndpointID{}, false
	}
	return ai.PeerID, true
}

// UnaryAllowlistInterceptor returns a [grpc.UnaryServerInterceptor] that permits
// only RPCs from peers in allowed. Requests without a verified EndpointID fail
// with [codes.Unauthenticated]; requests from unlisted peers fail with
// [codes.PermissionDenied].
func UnaryAllowlistInterceptor(allowed ...key.EndpointID) grpc.UnaryServerInterceptor {
	set := makeAllowlist(allowed)
	return func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if err := checkAllowed(ctx, set); err != nil {
			return nil, err
		}
		return handler(ctx, req)
	}
}

// StreamAllowlistInterceptor returns a [grpc.StreamServerInterceptor] that
// permits only streaming RPCs from peers in allowed. Requests without a
// verified EndpointID fail with [codes.Unauthenticated]; requests from unlisted
// peers fail with [codes.PermissionDenied].
func StreamAllowlistInterceptor(allowed ...key.EndpointID) grpc.StreamServerInterceptor {
	set := makeAllowlist(allowed)
	return func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		if err := checkAllowed(ss.Context(), set); err != nil {
			return err
		}
		return handler(srv, ss)
	}
}

func makeAllowlist(ids []key.EndpointID) map[key.EndpointID]struct{} {
	set := make(map[key.EndpointID]struct{}, len(ids))
	for _, id := range ids {
		set[id] = struct{}{}
	}
	return set
}

func checkAllowed(ctx context.Context, set map[key.EndpointID]struct{}) error {
	id, ok := PeerIDFromContext(ctx)
	if !ok {
		return status.Error(codes.Unauthenticated, "grpciroh: missing peer EndpointID")
	}
	if _, ok := set[id]; !ok {
		return status.Errorf(codes.PermissionDenied, "grpciroh: peer %s is not allowed", id.Short())
	}
	return nil
}
