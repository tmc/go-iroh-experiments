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
	combined *access // a connection's verdicts, if set
}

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
	return len(g.values) == 0
}

// String returns a short description of g for logs.
func (g Grant) String() string {
	if g.combined != nil {
		return g.combined.String()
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
