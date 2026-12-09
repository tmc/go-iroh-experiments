package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tailcfg"
)

const lookupTimeout = 5 * time.Second

// Policy judges iroh connections by the app capability grants the tailnet
// policy gives their peers toward this node. It implements
// [iroh.EndpointHooks]; install it in place of [irohtailnet.Admit], with
// [irohtailnet.Options] or [iroh.WithHooks].
//
// Every connection, dialed or accepted, must come from a tailnet device
// that WhoIs can name, that is not on Deny, and that Require allows if it
// is set. A device shared in from another tailnet is refused unless its
// exact login is on SharedIn. An accepted connection is kept only if some
// value of the peer's grant allows its ALPN. A dialed connection is kept
// whatever the peer holds, because this node chose the peer, but nothing
// the peer starts on it is allowed beyond its grant.
//
// A Policy must not be copied after first use.
type Policy struct {
	// WhoIs looks up tailnet peers. A *local.Client is one.
	WhoIs irohtailnet.WhoIser
	// Cap is the capability name the policy file grants,
	// such as "example.com/cap/iroh".
	Cap tailcfg.PeerCapability
	// Require, if not nil, is a required list: a peer it does not allow
	// is refused whatever its grant. It intersects with the policy; it
	// never grants. Nil means the policy alone decides.
	Require irohtailnet.Allowlist
	// SharedIn lists the logins of devices shared in from another tailnet
	// that may be admitted. A grant with src "*" reaches a shared-in
	// device too, so the policy alone never admits one. Tags never match
	// a shared-in device: they belong to the other tailnet's policy.
	SharedIn irohtailnet.Allowlist
	// Deny refuses a peer whatever its grant. An entry is a login,
	// "tag:NAME", or "endpoint:" followed by an iroh endpoint ID, which
	// refuses that key on every connection. Tags never match a shared-in
	// device. An invalid entry refuses every peer.
	Deny []string
	// Recheck is how often [Policy.Watch] re-checks live connections:
	// one of the presets [RecheckStrict], [RecheckDefault],
	// [RecheckRelaxed] or [RecheckHandshakeOnly], or any positive
	// duration. Zero means RecheckDefault.
	Recheck time.Duration
	// Changes, if set, signals that the netmap may have changed, which
	// triggers an early re-check. [BusChanges] builds one from WatchIPNBus.
	Changes func(context.Context) (<-chan struct{}, error)
	// Binder, if set, turns on mode B: a connection with no tailnet path
	// is admitted for an endpoint bound to a device; see [Binder]. Nil
	// means such a connection is refused.
	Binder *Binder
	// Logf, if set, receives one line per decision.
	Logf func(format string, args ...any)

	mu    sync.Mutex
	conns map[*iroh.Conn]*connState
	woken chan struct{} // signaled when a connection is tracked
}

var _ iroh.EndpointHooks = (*Policy)(nil)

// connState is what Policy knows about one live connection.
type connState struct {
	conn   *iroh.Conn
	addr   string // the address WhoIs is asked about
	bound  bool   // admitted through a mode B binding
	alpn   string
	side   iroh.Side
	remote key.EndpointID

	mu    sync.Mutex
	id    irohtailnet.Identity
	grant Grant
}

func (s *connState) current() Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.grant
}

func (s *connState) set(id irohtailnet.Identity, g Grant) {
	s.mu.Lock()
	s.id, s.grant = id, g
	s.mu.Unlock()
}

// BeforeConnect implements [iroh.EndpointHooks]. It allows every dial; the
// decision is made once the handshake shows which path the peer is on.
func (*Policy) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error { return nil }

// AfterHandshake implements [iroh.EndpointHooks]. It finds the
// connection's tailnet source, looks up the peer's identity and grant,
// and refuses the connection with [irohtailnet.RejectCode] if the peer
// may not hold it. A connection with no tailnet path is refused, unless
// Binder is set and the remote endpoint is bound to a device; then that
// device is looked up at its tailnet address instead.
func (p *Policy) AfterHandshake(ctx context.Context, conn *iroh.Conn) error {
	st := &connState{conn: conn, alpn: conn.ALPN(), side: conn.Side(), remote: conn.RemoteID()}
	var device string
	if src, ok := irohtailnet.Source(conn.Paths()); ok {
		st.addr = src.String()
	} else {
		if p.Binder == nil {
			return p.refuse("no tailnet path", st.remote.String())
		}
		bd, err := p.Binder.lookup(st.remote)
		if err != nil {
			return p.refuse(err.Error(), st.remote.String())
		}
		st.addr, st.bound, device = bd.ip.String(), true, bd.device
	}
	id, g, err := p.admit(ctx, st.addr, st.remote, st.side, st.alpn)
	if err != nil {
		return err
	}
	if st.bound && id.StableID != device {
		return p.refuse("bound device is no longer at its address", st.addr)
	}
	st.set(id, g)
	p.track(st)
	return nil
}

// admit decides on a new connection from the peer at addr with endpoint
// ID remote: side is whether it was dialed or accepted, and alpn is its
// ALPN.
func (p *Policy) admit(ctx context.Context, addr string, remote key.EndpointID, side iroh.Side, alpn string) (irohtailnet.Identity, Grant, error) {
	if err := p.denyEndpoint(remote); err != nil {
		return irohtailnet.Identity{}, Grant{}, p.refuse(err.Error(), addr)
	}
	id, g, err := p.judge(ctx, addr)
	if err != nil {
		return id, Grant{}, p.refuse(err.Error(), addr)
	}
	if side == iroh.SideServer && !g.Allows(Request{ALPN: alpn}) {
		return id, g, p.refuse(fmt.Sprintf("%s holds no grant for %q", describe(id), alpn), addr)
	}
	p.logf("irohtspolicy: allow %s %s from %s (%v): %v", side, alpn, addr, describe(id), g)
	return id, g, nil
}

// judge looks up the peer at addr and returns who it is and the grant it
// holds toward this node. It is an error if the lookup fails, if the
// peer is on Deny, if it is shared in and not on SharedIn by login, or if
// Require refuses it.
func (p *Policy) judge(ctx context.Context, addr string) (irohtailnet.Identity, Grant, error) {
	if p.WhoIs == nil {
		return irohtailnet.Identity{}, Grant{}, errors.New("whois: no lookup configured")
	}
	if p.Cap == "" {
		return irohtailnet.Identity{}, Grant{}, errors.New("no capability name configured")
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	r, err := p.WhoIs.WhoIs(ctx, addr)
	if err != nil {
		return irohtailnet.Identity{}, Grant{}, fmt.Errorf("whois %s: %w", addr, err)
	}
	id, err := irohtailnet.IdentityOf(r)
	if err != nil {
		return id, Grant{}, err
	}
	if err := p.denyIdentity(id); err != nil {
		return id, Grant{}, err
	}
	// A grant with src "*" reaches a shared-in device too, so the
	// policy alone never admits one: its login must be listed locally.
	if id.Shared && !p.SharedIn.Allows(id) {
		return id, Grant{}, fmt.Errorf("shared-in device %s is not on the shared-in list", describe(id))
	}
	if p.Require != nil && !p.Require.Allows(id) {
		return id, Grant{}, fmt.Errorf("%s is not on the required list", describe(id))
	}
	g, errs := Parse(r.CapMap, p.Cap)
	for _, err := range errs {
		p.logf("irohtspolicy: %s: skipped %v", describe(id), err)
	}
	return id, g, nil
}

// SetAllowlist sets Require and SharedIn to l: l is what agentirc's
// -allow flag means alongside a policy. Every peer must be on l, and a
// device shared in from another tailnet is admitted only if its login is
// on l, as with l alone.
func (p *Policy) SetAllowlist(l irohtailnet.Allowlist) {
	p.Require = l
	p.SharedIn = l
}

// denyEndpoint returns an error if id is on Deny, or Deny is invalid.
func (p *Policy) denyEndpoint(id key.EndpointID) error {
	for _, e := range p.Deny {
		s, ok := strings.CutPrefix(e, "endpoint:")
		if !ok {
			continue
		}
		d, err := key.ParseEndpointID(s)
		if err != nil {
			return fmt.Errorf("invalid deny entry %q: %v", e, err)
		}
		if d == id {
			return fmt.Errorf("endpoint %s is on the deny list", id)
		}
	}
	return nil
}

// denyIdentity returns an error if id is on Deny, or Deny is invalid.
func (p *Policy) denyIdentity(id irohtailnet.Identity) error {
	var names irohtailnet.Allowlist
	for _, e := range p.Deny {
		if s, ok := strings.CutPrefix(e, "endpoint:"); ok {
			if _, err := key.ParseEndpointID(s); err != nil {
				return fmt.Errorf("invalid deny entry %q: %v", e, err)
			}
			continue
		}
		if err := (irohtailnet.Allowlist{e}).Validate(); err != nil {
			return fmt.Errorf("deny list: %w", err)
		}
		names = append(names, e)
	}
	if names.Allows(id) {
		return fmt.Errorf("%s is on the deny list", describe(id))
	}
	return nil
}

// Check implements [irohtailnet.Checker] for TCP paths such as
// [irohtailnet.IDHandler]. It allows a peer that holds any valid value of
// the capability toward this node.
func (p *Policy) Check(ctx context.Context, remoteAddr string) (irohtailnet.Identity, error) {
	id, g, err := p.judge(ctx, remoteAddr)
	if err != nil {
		return id, p.refusal(err.Error(), remoteAddr)
	}
	if g.IsZero() {
		return id, p.refusal(describe(id)+" holds no grant", remoteAddr)
	}
	return id, nil
}

// CheckRequest is [Policy.Check] for one request: it allows the peer at
// remoteAddr only if its grant allows r. A TCP service names itself with
// a pseudo-ALPN of its own, such as "irc".
func (p *Policy) CheckRequest(ctx context.Context, remoteAddr string, r Request) (irohtailnet.Identity, error) {
	id, g, err := p.judge(ctx, remoteAddr)
	if err != nil {
		return id, p.refusal(err.Error(), remoteAddr)
	}
	if !g.Allows(r) {
		return id, p.refusal(fmt.Sprintf("%s holds no grant for %+v", describe(id), r), remoteAddr)
	}
	return id, nil
}

// track records st until its connection closes.
func (p *Policy) track(st *connState) {
	p.mu.Lock()
	if p.conns == nil {
		p.conns = make(map[*iroh.Conn]*connState)
	}
	p.conns[st.conn] = st
	if p.woken == nil {
		p.woken = make(chan struct{}, 1)
	}
	select {
	case p.woken <- struct{}{}:
	default:
	}
	p.mu.Unlock()
	go func() {
		<-st.conn.Context().Done()
		p.mu.Lock()
		delete(p.conns, st.conn)
		p.mu.Unlock()
	}()
}

func (p *Policy) state(conn *iroh.Conn) *connState {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.conns[conn]
}

// PeerAllows reports whether some live connection with the endpoint id
// holds a grant that allows r. Protocols that learn only a peer's
// endpoint ID, such as gossip, judge with it.
func (p *Policy) PeerAllows(id key.EndpointID, r Request) bool {
	allowed, _ := p.peerAllows(id, r)
	return allowed
}

// peerAllows is PeerAllows, and also reports whether any live
// connection with id is known.
func (p *Policy) peerAllows(id key.EndpointID, r Request) (allowed, known bool) {
	p.mu.Lock()
	var states []*connState
	for _, st := range p.conns {
		if st.remote == id {
			states = append(states, st)
		}
	}
	p.mu.Unlock()
	for _, st := range states {
		if st.current().Allows(r) {
			return true, true
		}
	}
	return false, len(states) > 0
}

func (p *Policy) refusal(reason, src string) error {
	p.logf("irohtspolicy: refuse %s: %s", src, reason)
	return errors.New(reason)
}

func (p *Policy) refuse(reason, src string) error {
	p.logf("irohtspolicy: refuse %s: %s", src, reason)
	return iroh.RejectHandshake(irohtailnet.RejectCode, reason)
}

func (p *Policy) logf(format string, args ...any) {
	if p.Logf != nil {
		p.Logf(format, args...)
	}
}

func describe(id irohtailnet.Identity) string {
	s := id.Login
	if s == "" {
		s = fmt.Sprint(id.Tags)
	}
	if id.Shared {
		s += " (shared)"
	}
	return s
}
