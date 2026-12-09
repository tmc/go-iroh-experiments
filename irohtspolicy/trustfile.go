package irohtspolicy

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/tailscale/hujson"
	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"tailscale.com/tailcfg"
)

// A Trust is a node's trust configuration, read from a trust file by
// [ParseTrust]: the authorities it trusts, and whom it refuses. Use its
// fields as a [Policy]'s Authorities and Deny.
type Trust struct {
	Authorities []Trusted
	Deny        []string
}

// A TrustEnv is what [ParseTrust] needs to build the authorities a trust
// file names.
type TrustEnv struct {
	// WhoIs looks up peers for a tailnet authority. A *local.Client is
	// one.
	WhoIs irohtailnet.WhoIser
	// Logf, if set, is given to the authorities ParseTrust builds.
	Logf func(format string, args ...any)
}

// ParseTrust parses a trust file. The file is HuJSON, JSON with comments
// and trailing commas, and is read only by this node:
//
//	{
//	  "authorities": {
//	    "corp": { "kind": "tailnet", "cap": "example.com/cap/iroh",
//	              "mode": "grant", "ceiling": "all" },
//	    "me":   { "kind": "local", "mode": "require",
//	              "scope": [{ "alpns": ["irc"] }],
//	              "allow": ["corp:alice@example.com", "endpoint:9a41…"] }
//	  },
//	  "deny": ["endpoint:3cbc…", "corp:carol@example.com"],
//	  "sharedIn": { "corp": ["dana@partner.example"] }
//	}
//
// Each authority has a kind, "tailnet" or "local", and a mode. A "grant"
// authority needs a "ceiling" and a "require" authority a "scope": "all",
// or a list of values in the grant schema. Principals in "allow" and
// "deny" are qualified with the authority that names them, or are
// "endpoint:" and an endpoint ID. "sharedIn" lists, per tailnet
// authority, the logins of shared-in devices it may admit.
//
// ParseTrust is strict: an unknown field, an unknown or unimplemented
// kind, a value it does not fully understand, and a missing ceiling or
// scope are errors, and nothing in the file is used. A require authority
// whose scope is "all" must be locally answerable, of kind "local", so
// that no remote authority can lock the node out. The kind "token" is
// reserved for delegation tokens.
func ParseTrust(b []byte, env TrustEnv) (*Trust, error) {
	std, err := hujson.Standardize(b)
	if err != nil {
		return nil, fmt.Errorf("trust file: %w", err)
	}
	var f struct {
		Authorities map[string]authorityEntry `json:"authorities"`
		Deny        []string                  `json:"deny"`
		SharedIn    map[string][]string       `json:"sharedIn"`
	}
	if err := json.Unmarshal(std, &f, json.RejectUnknownMembers(true)); err != nil {
		return nil, fmt.Errorf("trust file: %w", err)
	}
	if len(f.Authorities) == 0 {
		return nil, errors.New("trust file: no authorities")
	}
	names := slices.Sorted(func(yield func(string) bool) {
		for n := range f.Authorities {
			if !yield(n) {
				return
			}
		}
	})
	kinds := make(map[string]string)
	for _, n := range names {
		if err := validName(n); err != nil {
			return nil, fmt.Errorf("trust file: %w", err)
		}
		kinds[n] = f.Authorities[n].Kind
	}
	for n, logins := range f.SharedIn {
		if kinds[n] != "tailnet" {
			return nil, fmt.Errorf("trust file: sharedIn: %q is not a tailnet authority", n)
		}
		for _, l := range logins {
			if !irohtailnet.ValidLogin(l) {
				return nil, fmt.Errorf("trust file: sharedIn %s: %q is not a login; a shared-in device is admitted by its exact login only", n, l)
			}
		}
	}
	t := new(Trust)
	tailnets := 0
	for _, n := range names {
		tr, err := f.Authorities[n].build(n, kinds, f.SharedIn[n], env)
		if err != nil {
			return nil, fmt.Errorf("trust file: authority %s: %w", n, err)
		}
		if _, ok := tr.Authority.(*Tailnet); ok {
			tailnets++
		}
		t.Authorities = append(t.Authorities, tr)
	}
	if tailnets > 1 {
		return nil, errors.New("trust file: more than one tailnet authority: a second tailnet needs its own transport, which is not supported yet")
	}
	for _, e := range f.Deny {
		if err := checkQualified(e, kinds); err != nil {
			return nil, fmt.Errorf("trust file: deny: %w", err)
		}
		t.Deny = append(t.Deny, e)
	}
	return t, nil
}

// An authorityEntry is one authority in a trust file. Fields that no
// kind in this release takes are decoded only to refuse them by name.
type authorityEntry struct {
	Kind     string         `json:"kind"`
	Mode     string         `json:"mode"`
	Cap      *string        `json:"cap"`
	Ceiling  jsontext.Value `json:"ceiling"`
	Scope    jsontext.Value `json:"scope"`
	Allow    *[]string      `json:"allow"`
	MaxStale jsontext.Value `json:"maxStale"`
	Carrier  jsontext.Value `json:"carrier"`
}

func (e authorityEntry) build(name string, kinds map[string]string, sharedIn []string, env TrustEnv) (Trusted, error) {
	var tr Trusted
	switch e.Kind {
	case "tailnet":
		if e.Cap == nil || *e.Cap == "" {
			return tr, errors.New(`a tailnet authority needs "cap"`)
		}
		if e.Allow != nil {
			return tr, errors.New(`"allow" is for a local authority`)
		}
		if env.WhoIs == nil {
			return tr, errors.New("a tailnet authority needs a WhoIs lookup")
		}
		tr.Authority = &Tailnet{Label: name, WhoIs: env.WhoIs, Cap: tailcfg.PeerCapability(*e.Cap), SharedIn: sharedIn, Logf: env.Logf}
	case "local":
		if e.Cap != nil {
			return tr, errors.New(`"cap" is for a tailnet authority`)
		}
		if e.Allow == nil || len(*e.Allow) == 0 {
			return tr, errors.New(`a local authority needs a non-empty "allow"`)
		}
		for _, p := range *e.Allow {
			if err := checkQualified(p, kinds); err != nil {
				return tr, err
			}
		}
		tr.Authority = &Local{Label: name, Allow: slices.Clone(*e.Allow)}
	case "membership", "roompolicy":
		return tr, fmt.Errorf("kind %q is not implemented yet", e.Kind)
	case "token":
		return tr, errors.New(`kind "token" is reserved for delegation tokens, which are not implemented yet`)
	case "":
		return tr, errors.New(`no "kind"`)
	default:
		return tr, fmt.Errorf("unknown kind %q", e.Kind)
	}
	if e.MaxStale != nil {
		return tr, errors.New(`"maxStale": no authority kind a trust file can name reports when its data was current`)
	}
	if e.Carrier != nil {
		return tr, errors.New(`"carrier": a second carrier needs its own transport, which is not supported yet`)
	}
	var raw jsontext.Value
	switch e.Mode {
	case "grant":
		if e.Scope != nil {
			return tr, errors.New(`a grant authority is bounded by "ceiling", not "scope"`)
		}
		if e.Ceiling == nil {
			return tr, errors.New(`a grant authority needs a "ceiling": "all" or a list of values`)
		}
		tr.Mode, raw = ModeGrant, e.Ceiling
	case "require":
		if e.Ceiling != nil {
			return tr, errors.New(`a require authority gates a "scope", not a "ceiling"`)
		}
		if e.Scope == nil {
			return tr, errors.New(`a require authority needs a "scope": "all" or a list of values`)
		}
		tr.Mode, raw = ModeRequire, e.Scope
	case "":
		return tr, errors.New(`no "mode": want "grant" or "require"`)
	default:
		return tr, fmt.Errorf("unknown mode %q: want \"grant\" or \"require\"", e.Mode)
	}
	s, err := parseScopeJSON(raw)
	if err != nil {
		return tr, err
	}
	tr.Scope = s
	if tr.Mode == ModeRequire && s.IsAll() && e.Kind != "local" {
		return tr, fmt.Errorf("a %s authority cannot be required for every request: if it could not answer, it would refuse everyone; give it a narrow scope", e.Kind)
	}
	return tr, nil
}

// parseScopeJSON parses a ceiling or scope: the string "all", or a list
// of values in the grant schema.
func parseScopeJSON(raw jsontext.Value) (Scope, error) {
	switch raw.Kind() {
	case '"':
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return Scope{}, err
		}
		if s != "all" {
			return Scope{}, fmt.Errorf("scope %q: want \"all\" or a list of values", s)
		}
		return AllRequests, nil
	case '[':
		var vs []jsontext.Value
		if err := json.Unmarshal(raw, &vs); err != nil {
			return Scope{}, err
		}
		var ss []string
		for _, v := range vs {
			ss = append(ss, string(v))
		}
		return ParseScope(ss...)
	}
	return Scope{}, errors.New(`want "all" or a list of values`)
}

// checkQualified checks that e is "endpoint:ID", or a principal qualified
// with a tailnet authority in kinds: the only kind whose verdicts name a
// peer.
func checkQualified(e string, kinds map[string]string) error {
	pr, err := parsePrincipal(e, false)
	if err != nil {
		return err
	}
	if pr.authority == "" {
		return nil
	}
	switch k, ok := kinds[pr.authority]; {
	case !ok:
		return fmt.Errorf("entry %q names no authority in this file", e)
	case k != "tailnet":
		return fmt.Errorf("entry %q: a %s authority names no principals; use endpoint:ID", e, k)
	}
	if strings.HasPrefix(pr.name, "tag:") && strings.ContainsAny(pr.name[4:], "*?") {
		return fmt.Errorf("entry %q: there are no wildcards", e)
	}
	return nil
}
