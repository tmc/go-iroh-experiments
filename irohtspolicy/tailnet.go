package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"tailscale.com/tailcfg"
)

// A Tailnet is the tailnet policy as an [Authority]. WhoIs on the peer's
// tailnet address names the device, and the values of capability Cap the
// policy grants it toward this node are its verdict.
//
// It abstains for a peer with no tailnet address, and for a device
// shared in from another tailnet whose exact login is not on SharedIn: a
// grant with src "*" reaches shared-in devices too. A failed lookup is an
// error, so the Tailnet counts as unavailable.
type Tailnet struct {
	// Label is the authority's name; "" means "tailnet".
	Label string
	// WhoIs looks up tailnet peers. A *local.Client is one.
	WhoIs irohtailnet.WhoIser
	// Cap is the capability name the policy file grants,
	// such as "example.com/cap/iroh".
	Cap tailcfg.PeerCapability
	// SharedIn lists the logins of shared-in devices it may admit.
	SharedIn irohtailnet.Allowlist
	// Logf, if set, receives a line for each value it skips.
	Logf func(format string, args ...any)
}

var _ Authority = (*Tailnet)(nil)

// Name implements [Authority].
func (t *Tailnet) Name() string {
	if t.Label == "" {
		return "tailnet"
	}
	return t.Label
}

// byAddress reports that t's verdict depends only on the peer's tailnet
// address, so one lookup serves every connection from a device.
func (*Tailnet) byAddress() bool { return true }

// Judge implements [Authority]. It looks the peer up at p.Addr, or at the
// tailnet source among p.Paths if Addr is not set.
func (t *Tailnet) Judge(ctx context.Context, p Peer) (Verdict, error) {
	if t.WhoIs == nil {
		return Verdict{}, errors.New("whois: no lookup configured")
	}
	if t.Cap == "" {
		return Verdict{}, errors.New("no capability name configured")
	}
	addr := p.Addr
	if !addr.IsValid() {
		src, ok := irohtailnet.Source(p.Paths)
		if !ok {
			return Verdict{Status: Abstain, Reason: t.Name() + ": no tailnet path"}, nil
		}
		addr = src
	}
	ctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	r, err := t.WhoIs.WhoIs(ctx, whoisAddr(addr))
	if err != nil {
		return Verdict{}, fmt.Errorf("whois %s: %w", whoisAddr(addr), err)
	}
	id, err := irohtailnet.IdentityOf(r)
	if err != nil {
		return Verdict{Status: Abstain, Reason: err.Error()}, nil
	}
	if id.Shared && !t.SharedIn.Allows(id) {
		return Verdict{
			Status:    Abstain,
			Principal: describe(id),
			Identity:  id,
			Reason:    fmt.Sprintf("shared-in device %s is not on the shared-in list", describe(id)),
		}, nil
	}
	g, errs := Parse(r.CapMap, t.Cap)
	for _, err := range errs {
		if t.Logf != nil {
			t.Logf("irohtspolicy: %s: skipped %v", describe(id), err)
		}
	}
	return Verdict{
		Status:    Allow,
		Principal: describe(id),
		Names:     names(id),
		Identity:  id,
		Grant:     g,
	}, nil
}

// names returns the names a local list may match id by: its login, and
// its tags unless it is shared in, since another tailnet's tags mean
// nothing here.
func names(id irohtailnet.Identity) []string {
	var ns []string
	if id.Login != "" {
		ns = append(ns, id.Login)
	}
	if !id.Shared {
		ns = append(ns, id.Tags...)
	}
	return ns
}

// whoisAddr is the address WhoIs is asked about: ip:port, or the bare IP
// when there is no port.
func whoisAddr(ap netip.AddrPort) string {
	if ap.Port() == 0 {
		return ap.Addr().String()
	}
	return ap.String()
}

// parseAddr parses an ip:port or a bare IP.
func parseAddr(s string) (netip.AddrPort, error) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap, nil
	}
	ip, err := netip.ParseAddr(s)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("address %q: want ip:port or an IP", s)
	}
	return netip.AddrPortFrom(ip, 0), nil
}
