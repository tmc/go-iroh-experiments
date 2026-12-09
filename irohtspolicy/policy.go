package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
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

	// authorities are consulted after the tailnet policy WhoIs and Cap
	// describe, for tests of several authorities.
	authorities []Authority

	mu    sync.Mutex
	conns map[*iroh.Conn]*connState
	woken chan struct{} // signaled when a connection is tracked
}

var _ iroh.EndpointHooks = (*Policy)(nil)

// connState is what Policy knows about one live connection.
type connState struct {
	conn   *iroh.Conn
	addr   string // the tailnet address the peer is judged at
	bound  bool   // admitted through a mode B binding
	alpn   string
	side   iroh.Side
	remote key.EndpointID

	mu  sync.Mutex
	acc *access
}

// current returns what the connection's peer may do, as of now.
func (s *connState) current() Grant {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Grant{combined: s.acc}
}

func (s *connState) identity() irohtailnet.Identity {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.acc == nil {
		return irohtailnet.Identity{}
	}
	return s.acc.id
}

func (s *connState) update(acc *access) {
	s.mu.Lock()
	s.acc = acc
	s.mu.Unlock()
}

// peer returns the Peer s is judged as.
func (s *connState) peer() Peer {
	ap, _ := parseAddr(s.addr)
	return Peer{Endpoint: s.remote, Side: s.side, Addr: ap}
}

// BeforeConnect implements [iroh.EndpointHooks]. It allows every dial; the
// decision is made once the handshake shows which path the peer is on.
func (*Policy) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error { return nil }

// AfterHandshake implements [iroh.EndpointHooks]. It finds the
// connection's tailnet source, asks every authority about the peer, and
// refuses the connection with [irohtailnet.RejectCode] if the peer may
// not hold it. A connection with no tailnet path is judged with no
// tailnet address, unless Binder is set and the remote endpoint is bound
// to a device; then it is judged at that device's tailnet address.
func (p *Policy) AfterHandshake(ctx context.Context, conn *iroh.Conn) error {
	st := &connState{conn: conn, alpn: conn.ALPN(), side: conn.Side(), remote: conn.RemoteID()}
	peer := Peer{Endpoint: st.remote, Side: st.side, Paths: conn.Paths()}
	var device string
	unbound := errors.New("no tailnet path")
	if src, ok := irohtailnet.Source(peer.Paths); ok {
		st.addr, peer.Addr = src.String(), src
	} else if p.Binder != nil {
		bd, err := p.Binder.lookup(st.remote)
		if err == nil {
			st.addr, st.bound, device = bd.ip.String(), true, bd.device
			peer.Addr = netip.AddrPortFrom(bd.ip, 0)
		} else {
			unbound = err
		}
	}
	if peer.Addr.IsValid() {
		unbound = nil
	}
	acc, err := p.admit(ctx, peer, st.alpn, unbound)
	if err != nil {
		return err
	}
	if st.bound && acc.id.StableID != device {
		return p.refuse("bound device is no longer at its address", st.addr)
	}
	st.update(acc)
	p.track(st)
	return nil
}

// admit decides on a new connection from peer with ALPN alpn. If no
// authority knows a peer with no tailnet address, noAddr, if set, is the
// reason given: why the peer had none.
func (p *Policy) admit(ctx context.Context, peer Peer, alpn string, noAddr error) (*access, error) {
	src := whoisAddr(peer.Addr)
	if !peer.Addr.IsValid() {
		src = peer.Endpoint.String()
	}
	acc, err := p.judge(ctx, peer)
	if err != nil {
		if noAddr != nil && acc != nil && acc.refused == "" {
			err = noAddr
		}
		return acc, p.refuse(err.Error(), src)
	}
	if peer.Side == iroh.SideServer && !acc.allows(Request{ALPN: alpn}) {
		return acc, p.refuse(fmt.Sprintf("%s holds no grant for %q", describe(acc.id), alpn), src)
	}
	p.logf("irohtspolicy: allow %s %s from %s (%v): %v", peer.Side, alpn, src, describe(acc.id), acc)
	return acc, nil
}

// authorityList returns the authorities p consults: the tailnet policy
// WhoIs and Cap describe, if either is set, then the others.
func (p *Policy) authorityList() []Authority {
	var as []Authority
	if p.WhoIs != nil || p.Cap != "" {
		as = append(as, &Tailnet{WhoIs: p.WhoIs, Cap: p.Cap, SharedIn: p.SharedIn, Logf: p.Logf})
	}
	return append(as, p.authorities...)
}

// judge asks every authority about peer. It returns an error if the
// peer is refused whatever it asks: no authority knows it, it is on
// Deny, an authority denies its key, or Require refuses it.
func (p *Policy) judge(ctx context.Context, peer Peer) (*access, error) {
	return p.judgeWith(ctx, peer, nil)
}

// judgeWith is judge, reusing and filling memo so that a re-check asks
// an authority about each device once.
func (p *Policy) judgeWith(ctx context.Context, peer Peer, memo map[string]judged) (*access, error) {
	as := p.authorityList()
	if len(as) == 0 {
		return nil, errors.New("no authority configured")
	}
	acc := &access{at: time.Now()}
	for i, a := range as {
		k := memoKey(i, a, peer)
		j, ok := memo[k]
		if !ok {
			v, err := a.Judge(ctx, peer)
			j = judged{name: a.Name(), v: v, err: err}
			if memo != nil {
				memo[k] = j
			}
		}
		if isZero(acc.id) && j.err == nil {
			acc.id = j.v.Identity
		}
		acc.judged = append(acc.judged, j)
	}
	if acc.refused = p.refusal(peer, acc); acc.refused != "" {
		return acc, errors.New(acc.refused)
	}
	if !acc.known() {
		return acc, acc.unknown()
	}
	return acc, nil
}

// memoKey returns the key under which authority a, the i'th, answers
// about peer within one re-check.
func memoKey(i int, a Authority, peer Peer) string {
	k := fmt.Sprintf("%d %s", i, deviceKey(whoisAddr(peer.Addr)))
	if b, ok := a.(interface{ byAddress() bool }); ok && b.byAddress() {
		return k
	}
	return k + " " + peer.Endpoint.String()
}

// refusal returns why peer is refused whatever it asks, or "".
func (p *Policy) refusal(peer Peer, acc *access) string {
	if err := p.denyEndpoint(peer.Endpoint); err != nil {
		return err.Error()
	}
	for _, j := range acc.judged {
		if j.err == nil && j.v.Status == Deny {
			return fmt.Sprintf("%s denies the peer: %s", j.name, j.v.Reason)
		}
	}
	if isZero(acc.id) {
		if p.Require != nil {
			return "no tailnet identity to match the required list"
		}
		return ""
	}
	if err := p.denyIdentity(acc.id); err != nil {
		return err.Error()
	}
	if p.Require != nil && !p.Require.Allows(acc.id) {
		return fmt.Sprintf("%s is not on the required list", describe(acc.id))
	}
	return ""
}

// judgeAddr judges the peer at remoteAddr, an ip:port or an IP, on a TCP
// path.
func (p *Policy) judgeAddr(ctx context.Context, remoteAddr string) (*access, error) {
	ap, err := parseAddr(remoteAddr)
	if err != nil {
		return nil, err
	}
	return p.judge(ctx, Peer{Addr: ap})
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
	acc, err := p.judgeAddr(ctx, remoteAddr)
	if err != nil {
		return identityOf(acc), p.refuseTCP(err.Error(), remoteAddr)
	}
	if !acc.holdsAny() {
		return acc.id, p.refuseTCP(describe(acc.id)+" holds no grant", remoteAddr)
	}
	return acc.id, nil
}

// CheckRequest is [Policy.Check] for one request: it allows the peer at
// remoteAddr only if its grant allows r. A TCP service names itself with
// a pseudo-ALPN of its own, such as "irc".
func (p *Policy) CheckRequest(ctx context.Context, remoteAddr string, r Request) (irohtailnet.Identity, error) {
	acc, err := p.judgeAddr(ctx, remoteAddr)
	if err != nil {
		return identityOf(acc), p.refuseTCP(err.Error(), remoteAddr)
	}
	if !acc.allows(r) {
		return acc.id, p.refuseTCP(fmt.Sprintf("%s holds no grant for %+v", describe(acc.id), r), remoteAddr)
	}
	return acc.id, nil
}

func isZero(id irohtailnet.Identity) bool {
	return id.StableID == "" && id.Login == "" && len(id.Tags) == 0
}

func identityOf(acc *access) irohtailnet.Identity {
	if acc == nil {
		return irohtailnet.Identity{}
	}
	return acc.id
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

func (p *Policy) refuseTCP(reason, src string) error {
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
