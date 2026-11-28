package grpciroh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/resolver"
)

// ALPN is the iroh ALPN that routes gRPC-over-iroh connections.
const ALPN = "grpc/iroh/1"

// Scheme is the gRPC target URI scheme resolved by [NewResolverBuilder].
// Targets take the form "iroh://<endpoint-id>" with optional query parameters:
//   - addr=<ip:port> (repeatable direct UDP address hint)
//   - relay=<url> (repeatable relay URL hint)
const Scheme = "iroh"

// NewDialer returns a dial function for [grpc.WithContextDialer] that opens one
// bidirectional iroh stream per gRPC channel. gRPC layers HTTP/2 over that
// single stream and multiplexes every RPC call as an HTTP/2 stream within it;
// it does not open a new iroh stream per call.
//
// The address argument supplied by gRPC is ignored: conn is already connected
// to a known peer. The caller owns conn's lifecycle.
func NewDialer(conn *iroh.Conn) func(ctx context.Context, addr string) (net.Conn, error) {
	return func(ctx context.Context, _ string) (net.Conn, error) {
		return openStreamConn(ctx, conn)
	}
}

// DialOptions returns the [grpc.DialOption] values needed to run gRPC over conn:
// the iroh stream dialer, [NewCredentials] transport credentials exposing the
// peer's EndpointID, and resolvers accepting both "iroh://<id>" and bare "<id>"
// targets.
func DialOptions(conn *iroh.Conn) []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithContextDialer(NewDialer(conn)),
		grpc.WithTransportCredentials(NewCredentials()),
		grpc.WithResolvers(NewResolverBuilder(), endpointIDResolver{}),
	}
}

// Conn wraps a [*grpc.ClientConn] that owns the underlying [*iroh.Conn].
// Closing it closes both. Use [NewClient] when the adapter, not the caller,
// created the iroh.Conn; when the caller owns the iroh.Conn, use [DialOptions]
// with [grpc.NewClient] directly and close each independently.
type Conn struct {
	*grpc.ClientConn
	iroh *iroh.Conn
}

// NewClient returns a gRPC client connection that runs over conn and takes
// ownership of conn: Close closes the gRPC connection and then conn.
//
// Target sets the HTTP/2 :authority pseudo-header. Pass
// conn.RemoteID().String() for authority keyed on the peer's identity. Extra
// options are appended after the iroh dialer and credentials.
func NewClient(conn *iroh.Conn, target string, extra ...grpc.DialOption) (*Conn, error) {
	cc, err := grpc.NewClient(target, append(DialOptions(conn), extra...)...)
	if err != nil {
		// NewClient owns conn, so close it rather than leak it on the error path.
		conn.Close()
		return nil, err
	}
	return &Conn{ClientConn: cc, iroh: conn}, nil
}

// Close closes the gRPC client connection and the underlying iroh connection.
func (c *Conn) Close() error {
	err := c.ClientConn.Close()
	if cerr := c.iroh.Close(); err == nil {
		err = cerr
	}
	return err
}

// DialOption configures an endpoint-backed [Dialer].
type DialOption func(*dialConfig)

type dialConfig struct {
	alpn     string
	use0RTT  bool
	resolver func(context.Context, key.EndpointID) (netaddr.EndpointAddr, error)
}

// WithALPN overrides the ALPN used when dialing peers. Defaults to [ALPN].
func WithALPN(alpn string) DialOption {
	return func(c *dialConfig) {
		if alpn != "" {
			c.alpn = alpn
		}
	}
}

// With0RTT enables 0-RTT session resumption on dial via [iroh.Endpoint.ConnectEarly]
// and [iroh.Connecting.Into0RTT]. When no session ticket is cached for a peer,
// the dial falls back transparently to a standard 1-RTT handshake.
//
// 0-RTT early data is replayable before the handshake completes. Use this only
// when initial connection establishment or idempotent RPCs can tolerate replay.
func With0RTT() DialOption {
	return func(c *dialConfig) {
		c.use0RTT = true
	}
}

// WithAddrResolver supplies a custom address lookup function invoked when
// dialing an EndpointID. Hints returned by fn are merged with any query
// parameters in the target URI.
func WithAddrResolver(fn func(context.Context, key.EndpointID) (netaddr.EndpointAddr, error)) DialOption {
	return func(c *dialConfig) {
		c.resolver = fn
	}
}

// Dialer dials gRPC streams over an [*iroh.Endpoint], pooling one [*iroh.Conn]
// per remote [key.EndpointID] and transparently reconnecting when a cached
// connection closes or drops.
//
// A Dialer is safe for concurrent use. Call [Dialer.Close] to close cached
// connections when done.
type Dialer struct {
	ep  *iroh.Endpoint
	cfg dialConfig

	mu     sync.Mutex
	closed bool
	conns  map[key.EndpointID]*iroh.Conn
}

// NewEndpointDialer returns a [Dialer] backed by ep.
func NewEndpointDialer(ep *iroh.Endpoint, opts ...DialOption) *Dialer {
	cfg := dialConfig{alpn: ALPN}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return &Dialer{
		ep:    ep,
		cfg:   cfg,
		conns: make(map[key.EndpointID]*iroh.Conn),
	}
}

// EndpointDialOptions returns the [grpc.DialOption] values to dial "iroh://"
// targets using ep with connection pooling, automatic reconnection, and
// EndpointID transport credentials.
func EndpointDialOptions(ep *iroh.Endpoint, opts ...DialOption) []grpc.DialOption {
	d := NewEndpointDialer(ep, opts...)
	return d.DialOptions()
}

// DialOptions returns the [grpc.DialOption] values wired to this Dialer.
func (d *Dialer) DialOptions() []grpc.DialOption {
	return []grpc.DialOption{
		grpc.WithContextDialer(d.DialContext),
		grpc.WithTransportCredentials(NewCredentials()),
		grpc.WithResolvers(NewResolverBuilder()),
	}
}

// Conn returns the currently cached [*iroh.Conn] for id, if any.
func (d *Dialer) Conn(id key.EndpointID) (*iroh.Conn, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	c, ok := d.conns[id]
	return c, ok
}

// Close closes all cached [*iroh.Conn] values. It does not close the underlying
// [*iroh.Endpoint].
func (d *Dialer) Close() error {
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil
	}
	d.closed = true
	conns := make([]*iroh.Conn, 0, len(d.conns))
	for id, c := range d.conns {
		conns = append(conns, c)
		delete(d.conns, id)
	}
	d.mu.Unlock()

	var firstErr error
	for _, c := range conns {
		if err := c.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

// DialContext opens a bidirectional stream to the peer named by targetAddr,
// reusing a healthy cached [*iroh.Conn] or establishing a new one if needed.
func (d *Dialer) DialContext(ctx context.Context, targetAddr string) (net.Conn, error) {
	addr, err := parseTargetAddr(targetAddr)
	if err != nil {
		return nil, err
	}

	// Fast path: reuse an existing healthy connection.
	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return nil, net.ErrClosed
	}
	cached := d.conns[addr.ID]
	d.mu.Unlock()

	if cached != nil && cached.Context().Err() == nil {
		if sc, err := openStreamConn(ctx, cached); err == nil {
			return sc, nil
		}
		d.evict(addr.ID, cached)
	} else if cached != nil {
		d.evict(addr.ID, cached)
	}

	// Resolve additional hints if configured.
	if d.cfg.resolver != nil {
		resolved, err := d.cfg.resolver(ctx, addr.ID)
		if err != nil {
			return nil, fmt.Errorf("grpciroh: resolve %s: %w", addr.ID.Short(), err)
		}
		addr = mergeEndpointAddrs(resolved, addr)
	}

	conn, err := d.dialPeer(ctx, addr)
	if err != nil {
		return nil, err
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		conn.Close()
		return nil, net.ErrClosed
	}
	prev := d.conns[addr.ID]
	d.conns[addr.ID] = conn
	d.mu.Unlock()
	if prev != nil && prev != conn {
		prev.Close()
	}

	sc, err := openStreamConn(ctx, conn)
	if err != nil {
		d.evict(addr.ID, conn)
		return nil, err
	}
	return sc, nil
}

func (d *Dialer) dialPeer(ctx context.Context, addr netaddr.EndpointAddr) (*iroh.Conn, error) {
	if d.cfg.use0RTT {
		connecting, err := d.ep.ConnectEarly(ctx, addr, d.cfg.alpn)
		if err != nil {
			return nil, fmt.Errorf("grpciroh: connect early %s: %w", addr.ID.Short(), err)
		}
		conn, _ := connecting.Into0RTT()
		return conn, nil
	}
	conn, err := d.ep.Connect(ctx, addr, d.cfg.alpn)
	if err != nil {
		return nil, fmt.Errorf("grpciroh: connect %s: %w", addr.ID.Short(), err)
	}
	return conn, nil
}

func (d *Dialer) evict(id key.EndpointID, stale *iroh.Conn) {
	d.mu.Lock()
	if d.conns[id] == stale {
		delete(d.conns, id)
	}
	d.mu.Unlock()
	stale.Close()
}

// NewResolverBuilder returns a [resolver.Builder] for the "iroh" URI scheme.
// It validates the EndpointID in "iroh://<endpoint-id>[?addr=...&relay=...]"
// and forwards the target to the gRPC dialer.
func NewResolverBuilder() resolver.Builder {
	return irohResolverBuilder{}
}

type irohResolverBuilder struct{}

func (irohResolverBuilder) Scheme() string { return Scheme }

func (irohResolverBuilder) Build(target resolver.Target, cc resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	ep := target.Endpoint()
	if ep == "" {
		ep = target.URL.Host
	}
	if ep == "" {
		return nil, errors.New("grpciroh: empty iroh target EndpointID")
	}
	addrStr := ep
	if q := target.URL.RawQuery; q != "" {
		addrStr = ep + "?" + q
	}
	if _, err := parseTargetAddr(addrStr); err != nil {
		return nil, err
	}
	r := irohResolver{addr: addrStr, cc: cc}
	r.ResolveNow(resolver.ResolveNowOptions{})
	return r, nil
}

type irohResolver struct {
	addr string
	cc   resolver.ClientConn
}

func (r irohResolver) ResolveNow(resolver.ResolveNowOptions) {
	r.cc.UpdateState(resolver.State{
		Addresses: []resolver.Address{{Addr: r.addr}},
	})
}

func (irohResolver) Close() {}

// endpointIDResolver preserves compatibility with bare EndpointID targets
// passed to grpc.NewClient(peerID.String(), grpciroh.DialOptions(conn)...).
type endpointIDResolver struct{}

func (endpointIDResolver) Build(target resolver.Target, cc resolver.ClientConn, _ resolver.BuildOptions) (resolver.Resolver, error) {
	r := endpointIDResolution{target: target, cc: cc}
	r.ResolveNow(resolver.ResolveNowOptions{})
	return r, nil
}

func (endpointIDResolver) Scheme() string { return "dns" }

type endpointIDResolution struct {
	target resolver.Target
	cc     resolver.ClientConn
}

func (r endpointIDResolution) ResolveNow(resolver.ResolveNowOptions) {
	r.cc.UpdateState(resolver.State{Addresses: []resolver.Address{{Addr: r.target.Endpoint()}}})
}

func (endpointIDResolution) Close() {}

func parseTargetAddr(s string) (netaddr.EndpointAddr, error) {
	idStr := s
	var rawQuery string
	if i := strings.IndexByte(s, '?'); i >= 0 {
		idStr = s[:i]
		rawQuery = s[i+1:]
	}
	id, err := key.ParseEndpointID(idStr)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("grpciroh: invalid EndpointID %q: %w", idStr, err)
	}
	addr := netaddr.NewEndpointAddr(id)
	if rawQuery == "" {
		return addr, nil
	}
	vals, err := url.ParseQuery(rawQuery)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("grpciroh: invalid target query %q: %w", rawQuery, err)
	}
	for _, rawIP := range vals["addr"] {
		ap, err := netip.ParseAddrPort(rawIP)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("grpciroh: invalid addr hint %q: %w", rawIP, err)
		}
		addr = addr.WithIP(ap)
	}
	for _, rawRelay := range vals["relay"] {
		ru, err := netaddr.ParseRelayURL(rawRelay)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("grpciroh: invalid relay hint %q: %w", rawRelay, err)
		}
		addr = addr.WithRelayURL(ru)
	}
	return addr, nil
}

func mergeEndpointAddrs(base, extra netaddr.EndpointAddr) netaddr.EndpointAddr {
	out := base
	if out.ID.IsZero() {
		out.ID = extra.ID
	}
	for _, ap := range extra.IPAddrs() {
		out = out.WithIP(ap)
	}
	for _, ru := range extra.RelayURLs() {
		out = out.WithRelayURL(ru)
	}
	return out
}

// irohStreamConn wraps a net.Conn stream with a live reference to its parent
// *iroh.Conn so TransportCredentials can inspect handshake completion,
// authenticated RemoteID, Used0RTT, and KeyExchangeGroup.
type irohStreamConn struct {
	net.Conn
	parent *iroh.Conn
}

func openStreamConn(ctx context.Context, conn *iroh.Conn) (net.Conn, error) {
	sc, err := conn.OpenStreamConn(ctx)
	if err != nil {
		return nil, err
	}
	return irohStreamConn{Conn: sc, parent: conn}, nil
}

func (c irohStreamConn) RemoteID() key.EndpointID          { return c.parent.RemoteID() }
func (c irohStreamConn) Used0RTT() bool                    { return c.parent.Used0RTT() }
func (c irohStreamConn) KeyExchangeGroup() string          { return c.parent.KeyExchangeGroup() }
func (c irohStreamConn) HandshakeComplete() <-chan struct{} { return c.parent.HandshakeComplete() }
func (c irohStreamConn) ConnContext() context.Context      { return c.parent.Context() }
