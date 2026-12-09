package irohtspolicy

import (
	"strings"
	"testing"
)

const goodTrust = `// trust.hujson
{
  "authorities": {
    "corp": { "kind": "tailnet", "cap": "example.com/cap/iroh",
              "mode": "grant",
              "ceiling": [{ "alpns": ["/iroh-gossip/1"], "topics": ["irc:#ops"] }, { "alpns": ["irc"] }] },
    "me":   { "kind": "local", "mode": "require",
              "scope": [{ "alpns": ["irc"] }],
              "allow": ["corp:alice@example.com", "corp:tag:iroh-svc", "endpoint:%s"] },
    "lab":  { "kind": "local", "mode": "grant", "ceiling": "all",
              "allow": ["endpoint:%s"] },
  },
  "deny": ["endpoint:%s", "corp:mallory@example.com"],
  "sharedIn": { "corp": ["guest@other.example"] },
}`

func TestParseTrust(t *testing.T) {
	k := newKey(t).Public().EndpointID().String()
	b := []byte(strings.ReplaceAll(goodTrust, "%s", k))
	tr, err := ParseTrust(b, TrustEnv{WhoIs: testWhoIs()})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, a := range tr.Authorities {
		got = append(got, a.Authority.Name()+" "+a.Mode.String()+" "+a.Scope.String())
	}
	want := []string{
		"corp grant alpns=[/iroh-gossip/1] topics=[irc:#ops]; alpns=[irc]",
		"lab grant all",
		"me require alpns=[irc]",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("authorities:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	corp := tr.Authorities[0].Authority.(*Tailnet)
	if corp.Cap != testCap || len(corp.SharedIn) != 1 || corp.SharedIn[0] != "guest@other.example" {
		t.Errorf("corp = %+v", corp)
	}
	if len(tr.Deny) != 2 {
		t.Errorf("deny = %v", tr.Deny)
	}
	p := &Policy{Authorities: tr.Authorities, Deny: tr.Deny}
	if _, err := p.config(); err != nil {
		t.Errorf("Policy refuses what ParseTrust accepted: %v", err)
	}
}

// ParseTrust is strict: anything it does not fully understand refuses
// the whole file.
func TestParseTrustRefuses(t *testing.T) {
	k := newKey(t).Public().EndpointID().String()
	corp := `"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all" }`
	tests := []struct {
		name, file, want string
	}{
		{"not hujson", `{`, "trust file"},
		{"no authorities", `{}`, "no authorities"},
		{"unknown top-level field", `{"authorities": {` + corp + `}, "registries": []}`, "registries"},
		{"unknown authority field", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all", "revokes": "all" }}}`, "revokes"},
		{"duplicate authority", `{"authorities": {` + corp + `,` + corp + `}}`, "duplicate"},
		{"unknown kind", `{"authorities": {"x": { "kind": "ldap", "mode": "grant", "ceiling": "all" }}}`, `unknown kind "ldap"`},
		{"no kind", `{"authorities": {"x": { "mode": "grant", "ceiling": "all" }}}`, "no \"kind\""},
		{"token reserved", `{"authorities": {"x": { "kind": "token", "mode": "grant", "ceiling": "all" }}}`, "reserved"},
		{"membership not yet", `{"authorities": {"x": { "kind": "membership", "mode": "grant", "ceiling": "all" }}}`, "not implemented"},
		{"roompolicy not yet", `{"authorities": {"x": { "kind": "roompolicy", "mode": "grant", "ceiling": "all" }}}`, "not implemented"},
		{"no mode", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "ceiling": "all" }}}`, "no \"mode\""},
		{"unknown mode", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "deny", "ceiling": "all" }}}`, "unknown mode"},
		{"grant without ceiling", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant" }}}`, "needs a \"ceiling\""},
		{"grant with scope", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "scope": "all" }}}`, "not \"scope\""},
		{"require with ceiling", `{"authorities": {"me": { "kind": "local", "mode": "require", "ceiling": "all", "allow": ["endpoint:` + k + `"] }}}`, "not a \"ceiling\""},
		{"require without scope", `{"authorities": {"me": { "kind": "local", "mode": "require", "allow": ["endpoint:` + k + `"] }}}`, "needs a \"scope\""},
		{"empty ceiling", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": [] }}}`, "empty scope"},
		{"ceiling not all", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "everything" }}}`, "want \"all\""},
		{"ceiling value unknown field", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": [{"alpns": ["x"], "roles": ["a/b"]}] }}}`, "roles"},
		{"ceiling value wildcard", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": [{"alpns": ["x"], "topics": ["irc:*"]}] }}}`, "wildcards"},
		{"ceiling value no alpns", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": [{"topics": ["irc:#ops"]}] }}}`, "no alpns"},
		{"tailnet without cap", `{"authorities": {"corp": { "kind": "tailnet", "mode": "grant", "ceiling": "all" }}}`, "needs \"cap\""},
		{"tailnet with allow", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all", "allow": [] }}}`, "for a local"},
		{"local with cap", `{"authorities": {"me": { "kind": "local", "cap": "c", "mode": "grant", "ceiling": "all", "allow": ["endpoint:` + k + `"] }}}`, "for a tailnet"},
		{"local without allow", `{"authorities": {"me": { "kind": "local", "mode": "grant", "ceiling": "all" }}}`, "non-empty \"allow\""},
		{"unqualified allow", `{"authorities": {` + corp + `, "me": { "kind": "local", "mode": "grant", "ceiling": "all", "allow": ["alice@example.com"] }}}`, "qualify"},
		{"allow naming no authority", `{"authorities": {"me": { "kind": "local", "mode": "grant", "ceiling": "all", "allow": ["lab:alice@example.com"] }}}`, "names no authority"},
		{"allow naming a local", `{"authorities": {"me": { "kind": "local", "mode": "grant", "ceiling": "all", "allow": ["you:alice@example.com"] }, "you": { "kind": "local", "mode": "grant", "ceiling": "all", "allow": ["endpoint:` + k + `"] }}}`, "names no principals"},
		{"bad endpoint", `{"authorities": {"me": { "kind": "local", "mode": "grant", "ceiling": "all", "allow": ["endpoint:zz"] }}}`, "endpoint:zz"},
		{"unqualified deny", `{"authorities": {` + corp + `}, "deny": ["mallory@example.com"]}`, "qualify"},
		{"deny naming no authority", `{"authorities": {` + corp + `}, "deny": ["lab:mallory@example.com"]}`, "names no authority"},
		{"sharedIn on no tailnet", `{"authorities": {` + corp + `}, "sharedIn": {"lab": ["a@b.example"]}}`, "not a tailnet"},
		{"sharedIn tag", `{"authorities": {` + corp + `}, "sharedIn": {"corp": ["tag:x"]}}`, "not a login"},
		{"two tailnets", `{"authorities": {` + corp + `, "lab": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all" }}}`, "more than one tailnet"},
		{"maxStale", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all", "maxStale": "1m" }}}`, "maxStale"},
		{"carrier", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all", "carrier": "tsnet-lab" }}}`, "carrier"},
		{"reserved name", `{"authorities": {"endpoint": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all" }}}`, "reserved"},
		{"bad name", `{"authorities": {"Corp": { "kind": "tailnet", "cap": "c", "mode": "grant", "ceiling": "all" }}}`, "lowercase"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseTrust([]byte(tt.file), TrustEnv{WhoIs: testWhoIs()})
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error %q does not mention %q", err, tt.want)
			}
		})
	}
}

// A require authority that covers every request must be locally
// answerable; a remote one would lock everyone out while it is down.
func TestLintRemoteRequire(t *testing.T) {
	k := newKey(t).Public().EndpointID().String()
	tests := []struct {
		name string
		file string
		ok   bool
	}{
		{"remote require over everything", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "require", "scope": "all" }}}`, false},
		{"remote require, narrow", `{"authorities": {"corp": { "kind": "tailnet", "cap": "c", "mode": "require", "scope": [{"alpns": ["irc"]}] }}}`, true},
		{"local require over everything", `{"authorities": {"me": { "kind": "local", "mode": "require", "scope": "all", "allow": ["endpoint:` + k + `"] }}}`, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseTrust([]byte(tt.file), TrustEnv{WhoIs: testWhoIs()})
			if (err == nil) != tt.ok {
				t.Fatalf("ParseTrust = %v, want ok %v", err, tt.ok)
			}
		})
	}
}
