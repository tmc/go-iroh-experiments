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
	Login    string
	Node     string
	Tags     []string
	StableID string // the device's stable node ID
	Shared   bool   // shared into this tailnet from another one
}

// IdentityOf extracts an Identity from a WhoIs answer.
//
// Tailscale reports a placeholder login for a tagged device; IdentityOf
// drops it, so a tagged device can never match a login entry. A device with
// neither tags nor a login, such as a Funnel connection from the internet,
// is an error, as is a login that fails [ValidLogin].
func IdentityOf(r *apitype.WhoIsResponse) (Identity, error) {
	if r == nil || r.Node == nil {
		return Identity{}, errors.New("whois: no node in answer")
	}
	id := Identity{
		Node:     r.Node.Name,
		StableID: string(r.Node.StableID),
		Shared:   !r.Node.Sharer.IsZero(),
	}
	if len(r.Node.Tags) > 0 {
		id.Tags = slices.Clone(r.Node.Tags)
		return id, nil
	}
	if r.UserProfile == nil || r.UserProfile.LoginName == "" {
		return Identity{}, errors.New("whois: device has neither tags nor a user")
	}
	if !ValidLogin(r.UserProfile.LoginName) {
		return Identity{}, fmt.Errorf("whois: login %q is not of the form name@domain using letters, digits, '.', '_' and '-'", r.UserProfile.LoginName)
	}
	id.Login = r.UserProfile.LoginName
	return id, nil
}

// ValidLogin reports whether login can name a person: name@domain, where
// name uses only ASCII letters, digits, '.', '_' and '-', and domain only
// letters, digits, '.' and '-'. A '+' is refused: sub-addressing lets two
// logins read as one mailbox.
func ValidLogin(login string) bool {
	name, domain, ok := strings.Cut(login, "@")
	if !ok || name == "" || domain == "" {
		return false
	}
	for _, c := range name {
		if !isAlnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	for _, c := range domain {
		if !isAlnum(c) && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

func isAlnum(c rune) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

// An Allowlist holds exact login names and "tag:NAME" entries.
type Allowlist []string

// Allows reports whether id is on the list. An empty list allows nothing.
//
// A device shared in from another tailnet is allowed only by its exact
// login: its tags belong to the other tailnet's policy, not this one's.
func (a Allowlist) Allows(id Identity) bool {
	for _, e := range a {
		if strings.HasPrefix(e, "tag:") {
			if !id.Shared && slices.Contains(id.Tags, e) {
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

// Validate reports an error for a list that allows nobody or holds an entry
// that is neither a valid login nor tag:NAME. There are no wildcards.
func (a Allowlist) Validate() error {
	if len(a) == 0 {
		return errors.New("empty allowlist: nobody is allowed by default, name who may connect")
	}
	for _, e := range a {
		if name, ok := strings.CutPrefix(e, "tag:"); ok {
			if name == "" || strings.ContainsAny(name, "*?: \t") {
				return fmt.Errorf("invalid allowlist entry %q: want tag:NAME", e)
			}
			continue
		}
		if !ValidLogin(e) {
			return fmt.Errorf("invalid allowlist entry %q: want an exact login or tag:NAME", e)
		}
	}
	return nil
}

// credentialEnv lists the variables through which tsnet takes a credential
// in place of a person's login.
var credentialEnv = []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET"}

// CheckEnv reports an error if a tsnet credential variable is set in the
// environment that getenv reads. A credential passed that way is inherited
// by every child process and shows up in process listings.
func CheckEnv(getenv func(string) string) error {
	for _, v := range credentialEnv {
		if getenv(v) != "" {
			return fmt.Errorf("%s is set; unset it (a pod passes its key with a file, a person logs in through the printed URL)", v)
		}
	}
	return nil
}

// Admit refuses every connection whose peer is not on Allow. It implements
// [iroh.EndpointHooks]; install it with [iroh.WithHooks] or [Options]. Its
// [Admit.Check] judges connections that are not iroh's, such as a TCP
// listener's.
type Admit struct {
	WhoIs WhoIser
	Allow Allowlist
	// Bindings, if set, ties each untagged device to the first endpoint ID
	// it connected with; see [Bindings].
	Bindings *Bindings
	// Logf, if set, receives one line per decision.
	Logf func(format string, args ...any)
}

var _ iroh.EndpointHooks = (*Admit)(nil)

// BeforeConnect implements [iroh.EndpointHooks]. It allows every dial; the
// decision is made once the handshake shows which path the peer is on.
func (*Admit) BeforeConnect(context.Context, netaddr.EndpointAddr, string) error { return nil }

// AfterHandshake implements [iroh.EndpointHooks]. It finds the connection's
// tailnet source address, looks up who is behind it, and refuses the
// connection unless that identity is allowed and, with Bindings set, the
// device presents the endpoint ID it is bound to. A connection with no
// tailnet path, or whose lookup fails, is refused.
func (a *Admit) AfterHandshake(ctx context.Context, conn *iroh.Conn) error {
	src, ok := tailnetSource(conn.Paths())
	return a.admit(ctx, src, ok, conn.RemoteID().String())
}

// admit decides on a connection from endpoint whose tailnet source is src;
// ok is false when the connection has no tailnet path.
func (a *Admit) admit(ctx context.Context, src netip.AddrPort, ok bool, endpoint string) error {
	if !ok {
		return a.refuse("no tailnet path", "")
	}
	id, err := a.Check(ctx, src.String())
	if err != nil {
		return iroh.RejectHandshake(RejectCode, err.Error())
	}
	if a.Bindings != nil {
		if err := a.Bindings.Bind(id, endpoint); err != nil {
			return a.refuse(err.Error(), src.String())
		}
	}
	return nil
}

// Check looks up who is behind remoteAddr, an ip:port on the tailnet, and
// returns the identity if it is allowed. A failed lookup is a refusal.
func (a *Admit) Check(ctx context.Context, remoteAddr string) (Identity, error) {
	id, err := a.identify(ctx, remoteAddr)
	if err != nil {
		return Identity{}, a.refusal(err.Error(), remoteAddr)
	}
	if !a.Allow.Allows(id) {
		return id, a.refusal("not allowed: "+id.describe(), remoteAddr)
	}
	a.logf("irohtailnet: allow %s from %s", id.describe(), remoteAddr)
	return id, nil
}

func (a *Admit) identify(ctx context.Context, remoteAddr string) (Identity, error) {
	if a.WhoIs == nil {
		return Identity{}, errors.New("whois: no lookup configured")
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	r, err := a.WhoIs.WhoIs(ctx, remoteAddr)
	if err != nil {
		return Identity{}, fmt.Errorf("whois %s: %w", remoteAddr, err)
	}
	return IdentityOf(r)
}

func (a *Admit) refusal(reason, src string) error {
	a.logf("irohtailnet: refuse %s: %s", src, reason)
	return errors.New(reason)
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
	s := strings.Join(id.Tags, ",")
	if id.Login != "" {
		s = id.Login
	}
	if id.Shared {
		s += " (shared)"
	}
	return s
}

// Source returns the tailnet ip:port among a connection's paths: the
// first path address that is a [Transport] address on the tailnet. A
// connection with no such path, as one over IP or a relay, has none.
func Source(paths []iroh.PathInfo) (netip.AddrPort, bool) { return tailnetSource(paths) }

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
