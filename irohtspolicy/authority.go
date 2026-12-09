package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

// An Authority says what a peer may do toward this node. The tailnet
// policy is one, through [Tailnet]; an app can add its own, such as a
// membership log or a token issuer, each speaking about a peer's
// endpoint key.
type Authority interface {
	// Name is the authority's local name, such as "corp". Local lists
	// qualify principals with it: "corp:alice@example.com".
	Name() string
	// Judge returns the authority's verdict about p, or an error if it
	// cannot answer now. Judge must not block past ctx, and must not
	// change anything: a Policy calls it again on every re-check.
	Judge(ctx context.Context, p Peer) (Verdict, error)
}

// A Peer is what this node knows about the remote side of a connection.
// An iroh connection sets Endpoint, Side and Paths. A TCP path, such as
// the ID endpoint or IRC, sets only Addr.
type Peer struct {
	// Endpoint is the peer's endpoint ID, attested by the iroh TLS
	// handshake. It is zero on a TCP path.
	Endpoint key.EndpointID
	// Side is whether this node dialed the connection or accepted it.
	Side iroh.Side
	// Paths are the connection's paths; a tailnet source, if any, is
	// among them.
	Paths []iroh.PathInfo
	// Addr is the peer's tailnet address: on a TCP path the remote
	// address; on an iroh connection the tailnet source of its paths, or
	// in mode B the address of the device its endpoint is bound to. It is
	// the zero AddrPort if there is none.
	Addr netip.AddrPort
}

// A Status is the kind of answer a [Verdict] gives.
type Status int

const (
	// Abstain says nothing about the peer: the authority does not know
	// it, or cannot speak about it, as a tailnet authority cannot about
	// a peer with no path on that tailnet.
	Abstain Status = iota
	// Allow says the authority knows the peer, and that the peer may do
	// what the verdict's Grant allows, which may be nothing.
	Allow
	// Deny says the peer's key must be refused through every authority
	// on the node, whatever they say: the key is compromised.
	Deny
	// Unavailable says the authority cannot answer now. It is never an
	// allow. Judge reports it by returning an error.
	Unavailable
)

func (s Status) String() string {
	switch s {
	case Abstain:
		return "abstain"
	case Allow:
		return "allow"
	case Deny:
		return "deny"
	case Unavailable:
		return "unavailable"
	}
	return fmt.Sprintf("Status(%d)", int(s))
}

// A Verdict is one authority's answer about one peer. A request is
// allowed by the verdict only if its Status is Allow and its Grant allows
// the request; values are never combined with another authority's.
type Verdict struct {
	Status Status
	// Principal names the peer for logs, local to the authority, such as
	// "alice@example.com (laptop)" or "member bob".
	Principal string
	// Names are what local lists match: a login, or "tag:NAME", without
	// the authority's name. Local lists qualify them with Name.
	Names []string
	// Identity is the tailnet identity a tailnet authority found; it is
	// zero for every other authority.
	Identity irohtailnet.Identity
	// Grant is what the peer may do toward this node, by this authority.
	Grant Grant
	// Fresh is when the authority's data was last current, if it knows.
	Fresh time.Time
	// Expires is when the verdict stops holding; zero if never. An
	// expired verdict counts as unavailable.
	Expires time.Time
	// Reason says why the authority abstains or denies, for logs.
	Reason string
}

// A judged is one authority's answer for one peer.
type judged struct {
	name string
	v    Verdict
	err  error // the authority could not answer
}

// status returns j's status at now: an error or an expired verdict is
// Unavailable.
func (j judged) status(now time.Time) Status {
	if j.err != nil || j.v.Status == Unavailable {
		return Unavailable
	}
	if !j.v.Expires.IsZero() && !now.Before(j.v.Expires) {
		return Unavailable
	}
	return j.v.Status
}

// An access is what one peer may do toward this node: each authority's
// verdict, never merged, and why the peer is refused outright, if it is.
type access struct {
	judged  []judged
	at      time.Time            // when the verdicts were taken
	refused string               // non-empty: refused whatever it asks
	id      irohtailnet.Identity // the tailnet identity, if any authority found one
}

// allows reports whether r is allowed: the peer is not refused, and the
// grant of a single authority that allows the peer allows r.
func (a *access) allows(r Request) bool {
	if a == nil || a.refused != "" || r.ALPN == "" {
		return false
	}
	for _, j := range a.judged {
		if j.status(a.at) == Allow && j.v.Grant.Allows(r) {
			return true
		}
	}
	return false
}

// known reports whether some authority knows the peer, so that a
// connection this node dialed is kept.
func (a *access) known() bool {
	if a == nil || a.refused != "" {
		return false
	}
	for _, j := range a.judged {
		if j.status(a.at) == Allow {
			return true
		}
	}
	return false
}

// holdsAny reports whether some authority grants the peer anything.
func (a *access) holdsAny() bool {
	if a == nil || a.refused != "" {
		return false
	}
	for _, j := range a.judged {
		if j.status(a.at) == Allow && !j.v.Grant.IsZero() {
			return true
		}
	}
	return false
}

// unknown returns why no authority knows the peer.
func (a *access) unknown() error {
	var errs []string
	for _, j := range a.judged {
		switch {
		case j.err != nil:
			errs = append(errs, j.err.Error())
		case j.v.Reason != "":
			errs = append(errs, j.v.Reason)
		case j.status(a.at) == Unavailable:
			errs = append(errs, j.name+": verdict expired")
		}
	}
	if len(errs) == 0 {
		return errors.New("no authority knows the peer")
	}
	return errors.New(strings.Join(errs, "; "))
}

func (a *access) String() string {
	if a == nil {
		return "no grant"
	}
	var b strings.Builder
	for i, j := range a.judged {
		if i > 0 {
			b.WriteString("; ")
		}
		if len(a.judged) > 1 {
			b.WriteString(j.name + ": ")
		}
		switch s := j.status(a.at); s {
		case Allow:
			b.WriteString(j.v.Grant.String())
		default:
			b.WriteString(s.String())
		}
	}
	if a.refused != "" {
		b.WriteString("; refused: " + a.refused)
	}
	return b.String()
}
