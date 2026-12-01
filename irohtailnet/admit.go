package irohtailnet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/client/tailscale/apitype"
)

// RejectCode is the application close code [Admit] uses to refuse a
// connection.
const RejectCode = 0x7470 // "tp"

const lookupTimeout = 5 * time.Second

// A WhoIser looks up the tailnet identity behind an ip:port. A
// *local.Client from [tsnet.Server.LocalClient] is one.
type WhoIser interface {
	WhoIs(ctx context.Context, remoteAddr string) (*apitype.WhoIsResponse, error)
}

// An Identity is who a tailnet peer is. A tagged device belongs to its tags,
// and its Login is empty.
type Identity struct {
	Login string
	Node  string
	Tags  []string
}

// IdentityOf extracts an Identity from a WhoIs answer. Tailscale reports a
// placeholder login for a tagged device; IdentityOf drops it, so it can never
// match a login entry.
func IdentityOf(r *apitype.WhoIsResponse) (Identity, error) {
	if r == nil || r.Node == nil {
		return Identity{}, errors.New("whois: no node in answer")
	}
	id := Identity{Node: r.Node.Name}
	if len(r.Node.Tags) > 0 {
		id.Tags = slices.Clone(r.Node.Tags)
		return id, nil
	}
	if r.UserProfile == nil || r.UserProfile.LoginName == "" {
		return Identity{}, errors.New("whois: untagged node with no login")
	}
	id.Login = r.UserProfile.LoginName
	return id, nil
}

// An Allowlist holds exact login names and "tag:NAME" entries.
type Allowlist []string

// Allows reports whether id is on the list. An empty list allows nothing.
func (a Allowlist) Allows(id Identity) bool {
	for _, e := range a {
		if strings.HasPrefix(e, "tag:") {
			if slices.Contains(id.Tags, e) {
				return true
			}
			continue
		}
		if id.Login != "" && e == id.Login {
			return true
		}
	}
	return false
}

// Admit refuses every connection whose peer is not on Allow. It implements
// [iroh.EndpointHooks]; install it with [iroh.WithHooks] or [Options].
type Admit struct {
	WhoIs WhoIser
	Allow Allowlist
	// Logf, if set, receives one line per decision.
	Logf func(format string, args ...any)
}

var _ iroh.EndpointHooks = (*Admit)(nil)

// BeforeConnect implements [iroh.EndpointHooks]. It allows every dial; the
// decision is made once the handshake shows which path the peer is on.
func (*Admit) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error { return nil }

// AfterHandshake implements [iroh.EndpointHooks]. It finds the connection's
// tailnet source address, looks up who is behind it, and refuses the
// connection unless that identity is allowed. A connection with no tailnet
// path, or whose lookup fails, is refused.
func (a *Admit) AfterHandshake(ctx context.Context, conn *iroh.Conn) error {
	src, ok := tailnetSource(conn.Paths())
	return a.admit(ctx, src, ok)
}

// admit decides on a connection whose tailnet source is src; ok is false
// when the connection has no tailnet path.
func (a *Admit) admit(ctx context.Context, src netip.AddrPort, ok bool) error {
	if !ok {
		return a.refuse("no tailnet path", "")
	}
	id, err := a.identify(ctx, src)
	if err != nil {
		return a.refuse(err.Error(), src.String())
	}
	if !a.Allow.Allows(id) {
		return a.refuse("not allowed: "+id.describe(), src.String())
	}
	a.logf("irohtailnet: allow %s from %s", id.describe(), src)
	return nil
}

func (a *Admit) identify(ctx context.Context, src netip.AddrPort) (Identity, error) {
	if a.WhoIs == nil {
		return Identity{}, errors.New("whois: no lookup configured")
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	r, err := a.WhoIs.WhoIs(ctx, src.String())
	if err != nil {
		return Identity{}, fmt.Errorf("whois %s: %w", src, err)
	}
	return IdentityOf(r)
}

func (a *Admit) refuse(reason, src string) error {
	a.logf("irohtailnet: refuse %s: %s", src, reason)
	return iroh.RejectHandshake(RejectCode, reason)
}

func (a *Admit) logf(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

func (id Identity) describe() string {
	if id.Login != "" {
		return id.Login
	}
	return strings.Join(id.Tags, ",")
}

// tailnetSource returns the first path address that is a tailnet address of
// this transport.
func tailnetSource(paths []iroh.PathInfo) (netip.AddrPort, bool) {
	for _, p := range paths {
		if !p.HasAddr {
			continue
		}
		ca, ok := p.Addr.(netaddr.CustomAddr)
		if !ok {
			continue
		}
		if ap, ok := Decode(ca); ok && IsTailnetAddr(ap.Addr()) {
			return ap, true
		}
	}
	return netip.AddrPort{}, false
}
