package grpciroh

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// ErrCodeUnauthorized is the QUIC application error code sent by [AllowlistHook]
// when rejecting an unauthorized peer at handshake completion.
const ErrCodeUnauthorized uint64 = 0x403

// WithPreferPQ returns an [iroh.Option] that prefers post-quantum hybrid key
// exchange (X25519MLKEM768) while retaining classical fallback.
func WithPreferPQ() iroh.Option {
	return iroh.WithKeyExchangePolicy(iroh.KeyExchangePreferPQ)
}

// AllowlistHook returns an [iroh.EndpointHooks] that rejects incoming peer
// connections whose authenticated EndpointID is not in allowed, closing them
// with [iroh.RejectHandshake] before any application streams are dispatched.
// Outbound dials are unaffected.
func AllowlistHook(allowed ...key.EndpointID) iroh.EndpointHooks {
	return allowlistHook{allowed: makeAllowlist(allowed)}
}

// WithAllowlist returns an [iroh.Option] that installs [AllowlistHook] on an
// endpoint via [iroh.WithHooks].
func WithAllowlist(allowed ...key.EndpointID) iroh.Option {
	return iroh.WithHooks(AllowlistHook(allowed...))
}

type allowlistHook struct {
	allowed map[key.EndpointID]struct{}
}

func (allowlistHook) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error {
	return nil
}

func (h allowlistHook) AfterHandshake(_ context.Context, conn *iroh.Conn) error {
	if conn.Side() != iroh.SideServer {
		return nil
	}
	if _, ok := h.allowed[conn.RemoteID()]; !ok {
		return iroh.RejectHandshake(ErrCodeUnauthorized, "unauthorized peer")
	}
	return nil
}

// IncomingAddrFilter returns an [iroh.IncomingFilter] that accepts connections
// for which allow(in.RemoteAddr()) is true and rejects all others before the
// TLS handshake completes.
func IncomingAddrFilter(allow func(net.Addr) bool) iroh.IncomingFilter {
	return func(in *iroh.Incoming) iroh.IncomingFilterOutcome {
		if allow != nil && allow(in.RemoteAddr()) {
			return iroh.FilterAccept
		}
		return iroh.FilterReject
	}
}

// ListenOption configures a [Listener] created by [Listen].
type ListenOption func(*listenConfig)

type listenConfig struct {
	alpn       string
	accept0RTT bool
	filter     iroh.IncomingFilter
}

// WithListenALPN overrides the ALPN routed by [Listen]. Defaults to [ALPN].
func WithListenALPN(alpn string) ListenOption {
	return func(c *listenConfig) {
		if alpn != "" {
			c.alpn = alpn
		}
	}
}

// WithListen0RTT enables accepting 0-RTT early data via [iroh.Accepting.Into0RTT].
// When used with [NewCredentials], [transportCreds.ServerHandshake] still waits
// for handshake completion before exposing the peer's EndpointID to RPC handlers.
func WithListen0RTT() ListenOption {
	return func(c *listenConfig) {
		c.accept0RTT = true
	}
}

// WithIncomingFilter installs a pre-handshake [iroh.IncomingFilter] on the
// listener's underlying [iroh.Router].
func WithIncomingFilter(f iroh.IncomingFilter) ListenOption {
	return func(c *listenConfig) {
		c.filter = f
	}
}

// Listener adapts an [*iroh.Endpoint] into a [net.Listener] for [grpc.Server.Serve]
// with support for pre-handshake [iroh.IncomingFilter], 0-RTT acceptance, and
// full [AuthInfo] propagation (including [AuthInfo.KeyExchangeGroup]).
//
// For basic servers without filters or 0-RTT, [iroh.Endpoint.ListenStreams]
// works directly with [NewCredentials] as well.
type Listener struct {
	ep       *iroh.Endpoint
	router   *iroh.Router
	acceptCh chan net.Conn
	done     chan struct{}
	once     sync.Once
}

// Listen starts an [iroh.Router] on ep for [ALPN] (or the ALPN set by
// [WithListenALPN]) and returns a [net.Listener] yielding each accepted
// bidirectional stream as a [net.Conn].
func Listen(ep *iroh.Endpoint, opts ...ListenOption) (*Listener, error) {
	cfg := listenConfig{alpn: ALPN}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	l := &Listener{
		ep:       ep,
		acceptCh: make(chan net.Conn, 64),
		done:     make(chan struct{}),
	}
	var handler iroh.ProtocolHandler = listenerHandler{l: l}
	if cfg.accept0RTT {
		handler = earlyListenerHandler{listenerHandler: listenerHandler{l: l}}
	}
	var rcfg *iroh.RouterConfig
	if cfg.filter != nil {
		rcfg = &iroh.RouterConfig{IncomingFilter: cfg.filter}
	}
	r, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{
		cfg.alpn: handler,
	}, rcfg)
	if err != nil {
		return nil, fmt.Errorf("grpciroh: start router: %w", err)
	}
	l.router = r
	return l, nil
}

// Accept waits for and returns the next bidirectional stream as a [net.Conn].
func (l *Listener) Accept() (net.Conn, error) {
	select {
	case c := <-l.acceptCh:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// Close shuts down the listener and its underlying [iroh.Router]. It does not
// close the [*iroh.Endpoint].
func (l *Listener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.done)
		err = l.router.Shutdown(context.Background())
	})
	return err
}

// Addr returns the endpoint's local UDP address.
func (l *Listener) Addr() net.Addr {
	return net.UDPAddrFromAddrPort(l.ep.LocalAddr())
}

func (l *Listener) handleConn(ctx context.Context, conn *iroh.Conn) error {
	for {
		sc, err := conn.AcceptStreamConn(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return nil
			}
			return nil
		}
		wrapped := irohStreamConn{Conn: sc, parent: conn}
		select {
		case l.acceptCh <- wrapped:
		case <-ctx.Done():
			wrapped.Close()
			return nil
		case <-l.done:
			wrapped.Close()
			return nil
		}
	}
}

type listenerHandler struct {
	l *Listener
}

func (h listenerHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return h.l.handleConn(ctx, conn)
}

type earlyListenerHandler struct {
	listenerHandler
}

func (earlyListenerHandler) OnAccepting(_ context.Context, accepting *iroh.Accepting) (*iroh.Conn, error) {
	return accepting.Into0RTT()
}
