package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/key"
)

// A Mode is how a node trusts an authority.
type Mode int

const (
	// ModeGrant authorities contribute access: a request is allowed if
	// one of them allows it within its ceiling.
	ModeGrant Mode = iota + 1
	// ModeRequire authorities gate access: every one whose scope holds a
	// request must also allow it. Outside its scope it says nothing, and
	// it never grants.
	ModeRequire
)

func (m Mode) String() string {
	switch m {
	case ModeGrant:
		return "grant"
	case ModeRequire:
		return "require"
	}
	return fmt.Sprintf("Mode(%d)", int(m))
}

// A Trusted is an authority as this node trusts it: in a mode, within a
// scope. For a grant authority the scope is its ceiling: it allows
// nothing outside it, whatever its verdict says. For a require authority
// the scope is the set of requests it gates.
type Trusted struct {
	Authority Authority
	Mode      Mode
	// Scope is the ceiling or the gated set. The zero Scope holds nothing,
	// so a grant authority with it grants nothing.
	Scope Scope
	// MaxStale, if positive, makes a verdict whose Fresh time is older
	// than this count as unavailable.
	MaxStale time.Duration
}

// A Local is a list of principals kept by the node owner: today's
// -allow list, generalized. Each entry is "endpoint:" and an endpoint
// ID, or an authority's name, a colon, and a name that authority knows
// the peer by: "corp:alice@example.com", "corp:tag:server". A Local
// allows a peer it lists, with [Unlimited]; its Trusted scope bounds it.
//
// Judge alone matches only endpoint entries. A [Policy] also matches the
// other entries against the verdicts of the authorities they name, so a
// login is believed only from the authority it is qualified with. While
// that authority cannot answer, those entries match no one: its outage
// reaches every request the list covers, not only those within its own
// ceiling or scope.
type Local struct {
	// Label is the authority's name; "" means "local".
	Label string
	// Allow lists the principals.
	Allow []string
}

var _ Authority = (*Local)(nil)

// Name implements [Authority].
func (l *Local) Name() string {
	if l.Label == "" {
		return "local"
	}
	return l.Label
}

// Judge implements [Authority], matching only endpoint entries.
func (l *Local) Judge(_ context.Context, p Peer) (Verdict, error) {
	prs, err := l.principals()
	if err != nil {
		return Verdict{}, err
	}
	return l.match(prs, p, nil), nil
}

func (l *Local) principals() ([]principal, error) {
	prs := make([]principal, 0, len(l.Allow))
	for _, e := range l.Allow {
		pr, err := parsePrincipal(e, false)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", l.Name(), err)
		}
		prs = append(prs, pr)
	}
	return prs, nil
}

// match judges p against prs, l's parsed entries: its endpoint against
// endpoint entries, and every other entry against the names the verdict
// of the authority it names gives.
func (l *Local) match(prs []principal, p Peer, js []judged) Verdict {
	for i, pr := range prs {
		if pr.matches(p, js) {
			e := l.Allow[i]
			return Verdict{Status: Allow, Principal: e, Names: []string{e}, Grant: Unlimited()}
		}
	}
	return Verdict{Status: Abstain, Reason: "not on " + l.Name()}
}

// A principal is one entry of a local list or the deny list.
type principal struct {
	endpoint  key.EndpointID // for "endpoint:ID"
	authority string         // otherwise, the authority it is qualified with
	name      string         // and the name that authority knows the peer by
}

// defaultTailnet is the name of the tailnet authority Policy.WhoIs and
// Policy.Cap describe; unqualified entries of Policy.Require and
// Policy.Deny name its principals.
const defaultTailnet = "tailnet"

// parsePrincipal parses e. With unqualified set, a bare login or
// "tag:NAME" names a principal of the default tailnet authority.
func parsePrincipal(e string, unqualified bool) (principal, error) {
	prefix, rest, ok := strings.Cut(e, ":")
	switch {
	case ok && prefix == "endpoint":
		id, err := key.ParseEndpointID(rest)
		if err != nil {
			return principal{}, fmt.Errorf("entry %q: %v", e, err)
		}
		return principal{endpoint: id}, nil
	case !ok || prefix == "tag":
		if !unqualified {
			return principal{}, fmt.Errorf("entry %q: qualify it with its authority, as AUTHORITY:%s, or use endpoint:ID", e, e)
		}
		prefix, rest = defaultTailnet, e
	}
	if err := validName(prefix); err != nil {
		return principal{}, fmt.Errorf("entry %q: %v", e, err)
	}
	if err := (irohtailnet.Allowlist{rest}).Validate(); err != nil {
		return principal{}, fmt.Errorf("entry %q: want AUTHORITY:LOGIN or AUTHORITY:tag:NAME", e)
	}
	return principal{authority: prefix, name: rest}, nil
}

// matches reports whether pr is p: p's endpoint, or a name the verdict of
// pr's authority, among js, gives p.
func (pr principal) matches(p Peer, js []judged) bool {
	if pr.authority == "" {
		return p.Endpoint == pr.endpoint
	}
	j, ok := find(js, pr.authority)
	return ok && j.err == nil && slices.Contains(j.v.Names, pr.name)
}

// find returns the verdict of the authority named name.
func find(js []judged, name string) (judged, bool) {
	for _, j := range js {
		if j.name == name {
			return j, true
		}
	}
	return judged{}, false
}

// validName reports whether s may name an authority: lowercase letters,
// digits and '-', starting with a letter, and not a reserved prefix.
func validName(s string) error {
	if s == "" {
		return errors.New("empty authority name")
	}
	for i, c := range s {
		if !('a' <= c && c <= 'z' || i > 0 && ('0' <= c && c <= '9' || c == '-')) {
			return fmt.Errorf("authority name %q: want lowercase letters, digits and '-', starting with a letter", s)
		}
	}
	if s == "endpoint" || s == "tag" {
		return fmt.Errorf("authority name %q is reserved", s)
	}
	return nil
}

// A config is a Policy's authorities and deny list, checked.
type config struct {
	trusted []Trusted
	locals  [][]principal // the parsed entries of trusted[i], if a *Local
	deny    []principal
}

// config returns the authorities p consults, in order: the tailnet
// policy WhoIs and Cap describe, as a grant authority with no ceiling, if
// either is set; Require, as a required local list over that tailnet's
// identities, if set; then Authorities.
func (p *Policy) config() (*config, error) {
	c := new(config)
	if p.WhoIs != nil || p.Cap != "" {
		c.trusted = append(c.trusted, Trusted{
			Authority: &Tailnet{WhoIs: p.WhoIs, Cap: p.Cap, SharedIn: p.SharedIn, Logf: p.Logf},
			Mode:      ModeGrant,
			Scope:     AllRequests,
		})
	}
	if p.Require != nil {
		if len(c.trusted) == 0 {
			return nil, errors.New("Require needs the tailnet authority WhoIs and Cap describe")
		}
		l := &Local{Label: "require"}
		for _, e := range p.Require {
			if err := (irohtailnet.Allowlist{e}).Validate(); err != nil {
				return nil, fmt.Errorf("required list: %w", err)
			}
			l.Allow = append(l.Allow, defaultTailnet+":"+e)
		}
		c.trusted = append(c.trusted, Trusted{Authority: l, Mode: ModeRequire, Scope: AllRequests})
	}
	c.trusted = append(c.trusted, p.Authorities...)
	if len(c.trusted) == 0 {
		return nil, errors.New("no authority configured")
	}
	seen := map[string]bool{}
	tailnets := 0
	for _, t := range c.trusted {
		if t.Authority == nil {
			return nil, errors.New("trusted authority is nil")
		}
		n := t.Authority.Name()
		if err := validName(n); err != nil {
			return nil, err
		}
		if seen[n] {
			return nil, fmt.Errorf("two authorities named %q", n)
		}
		seen[n] = true
		if t.Mode != ModeGrant && t.Mode != ModeRequire {
			return nil, fmt.Errorf("authority %s: no mode", n)
		}
		if _, ok := t.Authority.(*Tailnet); ok {
			tailnets++
		}
	}
	if tailnets > 1 {
		return nil, errors.New("more than one tailnet authority: a second tailnet needs its own transport, which is not supported yet")
	}
	c.locals = make([][]principal, len(c.trusted))
	for i, t := range c.trusted {
		if l, ok := t.Authority.(*Local); ok {
			if err := c.checkEntries(l.Name(), l.Allow, false, seen); err != nil {
				return nil, err
			}
			c.locals[i], _ = l.principals()
		}
	}
	if err := c.checkEntries("deny list", p.Deny, true, seen); err != nil {
		return nil, err
	}
	for _, e := range p.Deny {
		pr, _ := parsePrincipal(e, true)
		c.deny = append(c.deny, pr)
	}
	return c, nil
}

// checkEntries checks that each entry of a list parses and names a known
// authority.
func (c *config) checkEntries(list string, entries []string, unqualified bool, known map[string]bool) error {
	for _, e := range entries {
		pr, err := parsePrincipal(e, unqualified)
		if err != nil {
			return fmt.Errorf("%s: %w", list, err)
		}
		if pr.authority != "" && !known[pr.authority] {
			return fmt.Errorf("%s: entry %q names no authority this node trusts", list, e)
		}
	}
	return nil
}

// judge asks each authority about peer, reusing memo if not nil, and
// combines the verdicts.
func (c *config) judge(ctx context.Context, peer Peer, memo map[string]judged) *access {
	js := make([]judged, len(c.trusted))
	for i, t := range c.trusted {
		if _, ok := t.Authority.(*Local); ok {
			continue // judged by resolve, from the others' verdicts
		}
		k := memoKey(i, t.Authority, peer)
		j, ok := memo[k]
		if !ok {
			v, err := t.Authority.Judge(ctx, peer)
			j = judged{v: v, err: err}
			if memo != nil {
				memo[k] = j
			}
		}
		js[i] = j
	}
	return c.resolve(peer, js, time.Now())
}

// resolve finishes the verdicts js, one per trusted authority with the
// local lists' left zero: it judges the local lists from the other
// verdicts, and finds whether the peer is refused outright.
func (c *config) resolve(peer Peer, js []judged, now time.Time) *access {
	acc := &access{at: now}
	for i, t := range c.trusted {
		js[i].name, js[i].mode, js[i].scope, js[i].maxStale = t.Authority.Name(), t.Mode, t.Scope, t.MaxStale
		if isZero(acc.id) && js[i].err == nil {
			acc.id = js[i].v.Identity
		}
	}
	for i, t := range c.trusted {
		if l, ok := t.Authority.(*Local); ok {
			js[i].v, js[i].err = l.match(c.locals[i], peer, js), nil
		}
	}
	acc.judged = js
	acc.refused = c.refusal(peer, acc)
	return acc
}

// refusal returns why peer is refused whatever it asks, or "": it is on
// the deny list, or some authority denies its key. A deny entry naming a
// principal of an authority that cannot answer refuses the peer too,
// since the peer may be that principal; an authority that cannot speak
// about the peer at all abstains instead, and its entries do not apply.
func (c *config) refusal(peer Peer, acc *access) string {
	for _, d := range c.deny {
		if d.authority == "" {
			if peer.Endpoint == d.endpoint {
				return fmt.Sprintf("endpoint %s is on the deny list", peer.Endpoint)
			}
			continue
		}
		j, _ := find(acc.judged, d.authority)
		switch {
		case j.status(acc.at) == Unavailable && j.v.Status != Deny:
			return fmt.Sprintf("the deny list names %s:%s, and %s cannot say who the peer is", d.authority, d.name, d.authority)
		case slices.Contains(j.v.Names, d.name):
			return fmt.Sprintf("%s:%s is on the deny list", d.authority, d.name)
		}
	}
	for _, j := range acc.judged {
		if j.err == nil && j.v.Status == Deny {
			return fmt.Sprintf("%s denies the peer: %s", j.name, j.v.Reason)
		}
	}
	return ""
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
