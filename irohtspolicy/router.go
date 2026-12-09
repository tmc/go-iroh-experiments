package irohtspolicy

import (
	"context"
	"errors"
	"fmt"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
)

type ctxKey struct{}

// Router returns an [iroh.Router] for ep that runs each of handlers with
// its connection's live grant in the context, for [GrantFrom] and
// [Allowed]. A connection the Policy did not admit is closed.
//
// A handler that implements [iroh.AcceptingHandler] is refused: it could
// use a connection, through 0-RTT, before the handshake hooks run.
func (p *Policy) Router(ep *iroh.Endpoint, handlers map[string]iroh.ProtocolHandler) (*iroh.Router, error) {
	wrapped := make(map[string]iroh.ProtocolHandler, len(handlers))
	for alpn, h := range handlers {
		if _, ok := h.(iroh.AcceptingHandler); ok {
			return nil, fmt.Errorf("irohtspolicy: handler for %q implements iroh.AcceptingHandler, which runs before the policy", alpn)
		}
		g := &guarded{p: p, h: h}
		if s, ok := h.(iroh.ShutdownHandler); ok {
			wrapped[alpn] = &guardedShutdown{guarded: g, s: s}
			continue
		}
		wrapped[alpn] = g
	}
	return iroh.NewRouter(ep, wrapped, nil)
}

// guarded runs h with its connection's state in the context.
type guarded struct {
	p *Policy
	h iroh.ProtocolHandler
}

func (g *guarded) Accept(ctx context.Context, conn *iroh.Conn) error {
	st := g.p.state(conn)
	if st == nil {
		conn.CloseWithError(irohtailnet.RejectCode, "not admitted by policy")
		return errors.New("irohtspolicy: connection was not admitted by this policy")
	}
	return g.h.Accept(context.WithValue(ctx, ctxKey{}, st), conn)
}

type guardedShutdown struct {
	*guarded
	s iroh.ShutdownHandler
}

func (g *guardedShutdown) Shutdown(ctx context.Context) { g.s.Shutdown(ctx) }

// GrantFrom returns the grant of the connection a handler run by
// [Policy.Router] is serving. It reads the grant as of now, so a
// re-check that narrows it takes effect on the next call.
func GrantFrom(ctx context.Context) (Grant, bool) {
	st, ok := ctx.Value(ctxKey{}).(*connState)
	if !ok {
		return Grant{}, false
	}
	return st.current(), true
}

// Allowed reports whether the connection a handler run by
// [Policy.Router] is serving may perform op on topic, within its ALPN.
// Either may be empty. A context without a connection allows nothing.
func Allowed(ctx context.Context, op, topic string) bool {
	st, ok := ctx.Value(ctxKey{}).(*connState)
	if !ok {
		return false
	}
	return st.current().Allows(Request{ALPN: st.alpn, Op: op, Topic: topic})
}
