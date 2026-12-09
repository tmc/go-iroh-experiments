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

// A judged is one authority's answer for one peer, with the mode and
// scope the node trusts it in.
type judged struct {
	name     string
	mode     Mode
	scope    Scope
	maxStale time.Duration
	v        Verdict
	err      error // the authority could not answer
}

// status returns j's status at now. An error, an expired verdict, and
// one older than maxStale are Unavailable.
func (j judged) status(now time.Time) Status {
	if j.err != nil || j.v.Status == Unavailable {
		return Unavailable
	}
	if !j.v.Expires.IsZero() && !now.Before(j.v.Expires) {
		return Unavailable
	}
	if j.maxStale > 0 && !j.v.Fresh.IsZero() && now.Sub(j.v.Fresh) > j.maxStale {
		return Unavailable
	}
	return j.v.Status
}

// grants reports whether j's own verdict allows r.
func (j judged) grants(r Request, now time.Time) bool {
	return j.status(now) == Allow && j.v.Grant.Allows(r)
}

// An access is what one peer may do toward this node: each authority's
// verdict, never merged, and why the peer is refused outright, if it is.
type access struct {
	judged  []judged
	at      time.Time            // when the verdicts were taken
	refused string               // non-empty: on the deny list, or denied by an authority
	id      irohtailnet.Identity // the tailnet identity, if an authority found one
}

// allows reports whether r is allowed. This is the combination rule:
//
//   - a peer that is refused (the deny list, or a Deny verdict) is
//     refused first, whatever any authority grants;
//   - then some grant authority must allow r, with r within its ceiling,
//     by a single value of its own grant;
//   - then every require authority whose scope holds r must allow r.
//
// An unavailable authority allows nothing: a grant authority's outage
// removes only its own grants, and a require authority's outage refuses
// only within its scope.
func (a *access) allows(r Request) bool {
	if a == nil || r.ALPN == "" {
		return false
	}
	if a.refused != "" {
		return false
	}
	granted := a.granted(r)
	for _, j := range a.judged {
		if j.mode != ModeRequire {
			continue
		}
		if !j.scope.Contains(r) {
			continue
		}
		if !j.grants(r, a.at) {
			return false
		}
	}
	return granted
}

// granted reports whether a single grant authority allows r within its
// ceiling.
func (a *access) granted(r Request) bool {
	for _, j := range a.judged {
		if j.mode != ModeGrant {
			continue
		}
		if j.scope.Contains(r) && j.grants(r, a.at) {
			return true
		}
	}
	return false
}

// known reports whether a connection this node dialed for r, a request
// naming only its ALPN, is kept: the peer is not refused, some grant
// authority knows it, whatever it grants, and every require authority
// whose scope holds r allows it.
func (a *access) known(r Request) bool {
	if a == nil || a.refused != "" {
		return false
	}
	for _, j := range a.judged {
		if j.mode == ModeRequire && j.scope.Contains(r) && j.status(a.at) != Allow {
			return false
		}
	}
	for _, j := range a.judged {
		if j.mode == ModeGrant && j.status(a.at) == Allow {
			return true
		}
	}
	return false
}

// holdsAny reports whether the peer may do something: it is not refused,
// some grant authority grants it something within its ceiling, and every
// require authority whose scope holds every request allows it.
func (a *access) holdsAny() bool {
	if a == nil || a.refused != "" {
		return false
	}
	for _, j := range a.judged {
		if j.mode == ModeRequire && j.scope.IsAll() && j.status(a.at) != Allow {
			return false
		}
	}
	for _, j := range a.judged {
		if j.mode == ModeGrant && j.status(a.at) == Allow && j.scope.clips(j.v.Grant) {
			return true
		}
	}
	return false
}

// reason returns why r is refused, for logs.
func (a *access) reason(r Request) string {
	if a.refused != "" {
		return a.refused
	}
	for _, j := range a.judged {
		in := j.scope.Contains(r)
		if r.ALPN == "" {
			in = j.scope.IsAll()
		}
		if j.mode == ModeRequire && in && j.status(a.at) != Allow {
			why := j.v.Reason
			if j.err != nil {
				why = j.err.Error()
			}
			if why == "" {
				why = "it does not allow " + describeRequest(r)
			}
			return fmt.Sprintf("required authority %s refuses: %s", j.name, why)
		}
	}
	if r.ALPN == "" {
		return describe(a.id) + " holds no grant"
	}
	return fmt.Sprintf("%s holds no grant for %s", describe(a.id), describeRequest(r))
}

func describeRequest(r Request) string {
	if r.Op == "" && r.Topic == "" {
		return fmt.Sprintf("%q", r.ALPN)
	}
	return fmt.Sprintf("%+v", r)
}

// unknown returns why no grant authority knows the peer.
func (a *access) unknown() error {
	var errs []string
	for _, j := range a.judged {
		if j.mode != ModeGrant {
			continue
		}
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
			b.WriteString(j.name)
			if j.mode == ModeRequire {
				b.WriteString(" (require)")
			}
			b.WriteString(": ")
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

// An Explanation is how a [Policy] decided one request from one peer.
type Explanation struct {
	// Allowed is the decision: what [Policy.CheckRequest] decides.
	Allowed bool
	// Reason says why the request was refused; it is "" if Allowed.
	Reason string
	// Identity is the tailnet identity an authority found, if any.
	Identity irohtailnet.Identity
	// Answers are the authorities' parts, in the order they are trusted.
	Answers []Answer
}

// An Answer is one authority's part in a decision.
type Answer struct {
	Authority string
	Mode      Mode
	Scope     Scope
	// InScope reports whether the request is within Scope.
	InScope bool
	// Status is the authority's answer to the request: Allow only if its
	// own grant allows the request, Abstain if it allows the peer other
	// things, or its verdict's Status.
	Status  Status
	Verdict Verdict
	// Err is why the authority could not answer.
	Err error
}

// Explain decides r from the peer at remoteAddr, as [Policy.CheckRequest]
// does, and says how. It returns an error only if remoteAddr is not an
// address or the Policy is misconfigured.
func (p *Policy) Explain(ctx context.Context, remoteAddr string, r Request) (Explanation, error) {
	acc, err := p.judgeAddr(ctx, remoteAddr)
	if acc == nil {
		return Explanation{}, err
	}
	e := Explanation{Allowed: err == nil && acc.allows(r), Identity: acc.id}
	switch {
	case err != nil:
		e.Reason = err.Error()
	case !e.Allowed:
		e.Reason = acc.reason(r)
	}
	for _, j := range acc.judged {
		st := j.status(acc.at)
		if st == Allow && !j.v.Grant.Allows(r) {
			st = Abstain
		}
		e.Answers = append(e.Answers, Answer{
			Authority: j.name,
			Mode:      j.mode,
			Scope:     j.scope,
			InScope:   j.scope.Contains(r),
			Status:    st,
			Verdict:   j.v,
			Err:       j.err,
		})
	}
	return e, nil
}
