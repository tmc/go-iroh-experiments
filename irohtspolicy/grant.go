package irohtspolicy

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"tailscale.com/tailcfg"
)

// A Request is one thing a peer asks to do: use an ALPN and, within it,
// perform an operation on a topic. Op and Topic may be empty.
type Request struct {
	ALPN  string
	Op    string
	Topic string
}

// A Grant is what a peer may do toward this node. [Parse] returns the
// values one authority grants under one capability name. A connection's
// grant, from [GrantFrom], holds every authority's verdict instead, and
// its Allows applies the rule [Policy] decides by. The zero Grant allows
// nothing.
type Grant struct {
	values   []value
	all      bool    // allows every request: see Unlimited
	combined *access // a connection's verdicts, if set
}

// Unlimited returns the Grant that allows every request with an ALPN. It
// is for an authority that grants its members everything, such as a
// local list or a membership log; the ceiling the node owner gives the
// authority bounds it.
func Unlimited() Grant { return Grant{all: true} }

// A value is one element of a capability's value list, as written in the
// policy file:
//
//	{"alpns": ["/iroh-gossip/1"], "ops": ["blobs/get"], "topics": ["irc:#ops"]}
type value struct {
	ALPNs  []string `json:"alpns"`
	Ops    []string `json:"ops"`
	Topics []string `json:"topics"`
}

// Parse returns the Grant for capability name in cm and an error for each
// value it skipped.
//
// Each value is decoded strictly: a value with a field Parse does not
// know, a value with no alpns, and a value with an empty or wildcard-like
// entry are skipped. Because grants only add access, skipping a value can
// only remove access.
func Parse(cm tailcfg.PeerCapMap, name tailcfg.PeerCapability) (Grant, []error) {
	var (
		g    Grant
		errs []error
	)
	for i, raw := range cm[name] {
		v, err := decodeValue([]byte(raw))
		if err != nil {
			errs = append(errs, fmt.Errorf("%s value %d: %w", name, i, err))
			continue
		}
		g.values = append(g.values, v)
	}
	return g, errs
}

func decodeValue(b []byte) (value, error) {
	var v value
	// Member names match case-sensitively, a repeated name is an error, and
	// so is anything after the value.
	if err := json.Unmarshal(b, &v, json.RejectUnknownMembers(true)); err != nil {
		return value{}, err
	}
	if len(v.ALPNs) == 0 {
		return value{}, errors.New("no alpns")
	}
	for _, list := range [][]string{v.ALPNs, v.Ops, v.Topics} {
		for _, e := range list {
			if e == "" || strings.ContainsAny(e, "*?") {
				return value{}, fmt.Errorf("entry %q: want an exact name, there are no wildcards", e)
			}
		}
	}
	return v, nil
}

// Allows reports whether a single value of g allows every part of r: its
// ALPN, its Op if not empty, and its Topic if not empty. Fields are never
// combined across values. A request with no ALPN is refused.
func (g Grant) Allows(r Request) bool {
	if g.combined != nil {
		return g.combined.allows(r)
	}
	if r.ALPN == "" {
		return false
	}
	if g.all {
		return true
	}
	for _, v := range g.values {
		if v.allows(r) {
			return true
		}
	}
	return false
}

func (v value) allows(r Request) bool {
	if !slices.Contains(v.ALPNs, r.ALPN) {
		return false
	}
	if r.Op != "" && !slices.Contains(v.Ops, r.Op) {
		return false
	}
	if r.Topic != "" && !slices.Contains(v.Topics, r.Topic) {
		return false
	}
	return true
}

// IsZero reports whether g holds no value, and so allows nothing.
func (g Grant) IsZero() bool {
	if g.combined != nil {
		return !g.combined.holdsAny()
	}
	return !g.all && len(g.values) == 0
}

// String returns a short description of g for logs.
func (g Grant) String() string {
	if g.combined != nil {
		return g.combined.String()
	}
	if g.all {
		return "everything"
	}
	if g.IsZero() {
		return "no grant"
	}
	var b strings.Builder
	for i, v := range g.values {
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "alpns=%v", v.ALPNs)
		if len(v.Ops) > 0 {
			fmt.Fprintf(&b, " ops=%v", v.Ops)
		}
		if len(v.Topics) > 0 {
			fmt.Fprintf(&b, " topics=%v", v.Topics)
		}
	}
	return b.String()
}

// A Scope is a set of requests: a grant authority's ceiling, or the
// requests a require authority gates. It is written as values of the
// grant schema, and a request is in the scope if a single value allows
// it, by the rule of [Grant.Allows]. So a value with no topics admits
// only requests without a topic. The zero Scope holds no request.
type Scope struct {
	values []value
	all    bool
}

// AllRequests is the Scope that holds every request. A trust file
// writes it as "all".
var AllRequests = Scope{all: true}

// ParseScope parses each of values, a JSON object of the grant schema.
// Unlike [Parse], it skips nothing: a value it does not fully understand
// is an error, since a skipped value would change what the scope holds.
func ParseScope(values ...string) (Scope, error) {
	if len(values) == 0 {
		return Scope{}, errors.New("empty scope: name at least one value, or use all")
	}
	var s Scope
	for i, raw := range values {
		v, err := decodeValue([]byte(raw))
		if err != nil {
			return Scope{}, fmt.Errorf("scope value %d: %w", i, err)
		}
		s.values = append(s.values, v)
	}
	return s, nil
}

// Contains reports whether r is in s. A request with no ALPN is in
// AllRequests and in no other scope.
func (s Scope) Contains(r Request) bool {
	if s.all {
		return true
	}
	for _, v := range s.values {
		if v.allows(r) {
			return true
		}
	}
	return false
}

// IsAll reports whether s holds every request.
func (s Scope) IsAll() bool { return s.all }

// clips reports whether some request g allows is in s.
func (s Scope) clips(g Grant) bool {
	switch {
	case g.IsZero():
		return false
	case s.all:
		return true
	case g.all:
		return len(s.values) > 0
	}
	for _, v := range g.values {
		for _, a := range v.ALPNs {
			if s.Contains(Request{ALPN: a}) {
				return true
			}
		}
	}
	return false
}

func (s Scope) String() string {
	if s.all {
		return "all"
	}
	if len(s.values) == 0 {
		return "nothing"
	}
	return Grant{values: s.values}.String()
}
