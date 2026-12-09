package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type fakeWhoIs map[string]*apitype.WhoIsResponse

func (f fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if r, ok := f[addr]; ok {
		return r, nil
	}
	return nil, errors.New("no such peer")
}

const name tailcfg.PeerCapability = "example.com/cap/iroh"

func TestCheck(t *testing.T) {
	who := fakeWhoIs{"100.64.0.1": {
		Node:        &tailcfg.Node{Name: "laptop.", StableID: "n1"},
		UserProfile: &tailcfg.UserProfile{LoginName: "alice@example.com"},
		CapMap: tailcfg.PeerCapMap{name: {
			`{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`,
			`{"alpns":["x"],"future":1}`,
		}},
	}}
	tests := []struct {
		r    irohtspolicy.Request
		want bool
		out  string
	}{
		{irohtspolicy.Request{ALPN: "/iroh-gossip/1", Topic: "irc:#ops"}, true, "allow"},
		{irohtspolicy.Request{ALPN: "/iroh-gossip/1", Topic: "irc:#dev"}, false, "deny"},
	}
	for _, tt := range tests {
		var buf bytes.Buffer
		ok, err := check(context.Background(), &buf, who, config{cap: string(name)}, "100.64.0.1", tt.r)
		if err != nil || ok != tt.want {
			t.Fatalf("check(%+v) = %v, %v; want %v", tt.r, ok, err, tt.want)
		}
		for _, s := range []string{"alice@example.com", "skipped", tt.out} {
			if !bytes.Contains(buf.Bytes(), []byte(s)) {
				t.Errorf("output lacks %q:\n%s", s, buf.String())
			}
		}
	}
	if _, err := check(context.Background(), new(bytes.Buffer), who, config{cap: string(name)}, "100.64.0.9", irohtspolicy.Request{}); err == nil {
		t.Error("check of an unknown peer succeeded")
	}
}

func peer(login string, shared bool, tags ...string) *apitype.WhoIsResponse {
	r := &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Name: "dev.", StableID: tailcfg.StableNodeID("n-" + login), Tags: tags},
		UserProfile: &tailcfg.UserProfile{LoginName: login},
		CapMap:      tailcfg.PeerCapMap{name: {`{"alpns":["/iroh-gossip/1"]}`}},
	}
	if shared {
		r.Node.Sharer = 9
	}
	return r
}

// check decides exactly as a Policy with the same lists does, so it can
// never print "allow" for a peer the Policy refuses.
func TestCheckMatchesPolicy(t *testing.T) {
	who := fakeWhoIs{
		"100.64.0.1": peer("alice@example.com", false),
		"100.64.0.2": peer("bob@example.com", false),
		"100.64.0.3": peer("tagged-devices", false, "tag:svc"),
		"100.64.0.4": peer("dana@partner.example", true),
	}
	configs := []struct {
		c config
		p func(*irohtspolicy.Policy)
	}{
		{config{}, func(*irohtspolicy.Policy) {}},
		{config{allow: "bob@example.com,dana@partner.example"}, func(p *irohtspolicy.Policy) {
			p.Require = irohtailnet.Allowlist{"bob@example.com", "dana@partner.example"}
			p.SharedIn = p.Require
		}},
		{config{require: "tag:svc"}, func(p *irohtspolicy.Policy) { p.Require = irohtailnet.Allowlist{"tag:svc"} }},
		{config{sharedIn: "dana@partner.example"}, func(p *irohtspolicy.Policy) { p.SharedIn = irohtailnet.Allowlist{"dana@partner.example"} }},
		{config{deny: "alice@example.com,tag:svc"}, func(p *irohtspolicy.Policy) { p.Deny = []string{"alice@example.com", "tag:svc"} }},
	}
	// want[i][addr] is the decision for configs[i], written out so a
	// fault shared by check and Policy still fails.
	want := []map[string]bool{
		{"100.64.0.1": true, "100.64.0.2": true, "100.64.0.3": true, "100.64.0.4": false},
		{"100.64.0.1": false, "100.64.0.2": true, "100.64.0.3": false, "100.64.0.4": true},
		{"100.64.0.1": false, "100.64.0.2": false, "100.64.0.3": true, "100.64.0.4": false},
		{"100.64.0.1": true, "100.64.0.2": true, "100.64.0.3": true, "100.64.0.4": true},
		{"100.64.0.1": false, "100.64.0.2": true, "100.64.0.3": false, "100.64.0.4": false},
	}
	r := irohtspolicy.Request{ALPN: "/iroh-gossip/1"}
	ctx := context.Background()
	for i, cf := range configs {
		cf.c.cap = string(name)
		p := &irohtspolicy.Policy{WhoIs: who, Cap: name}
		cf.p(p)
		for addr := range who {
			_, err := p.CheckRequest(ctx, addr, r)
			var buf bytes.Buffer
			got, cerr := check(ctx, &buf, who, cf.c, addr, r)
			if cerr != nil {
				t.Fatalf("config %d, %s: check: %v", i, addr, cerr)
			}
			if got != (err == nil) {
				t.Errorf("config %d %+v, %s: check says %v, Policy says %v\n%s", i, cf.c, addr, got, err, buf.String())
			}
			if got != want[i][addr] {
				t.Errorf("config %d %+v, %s: check says %v, want %v\n%s", i, cf.c, addr, got, want[i][addr], buf.String())
			}
		}
	}
}

func TestCheckConfigRefused(t *testing.T) {
	for _, c := range []config{
		{cap: string(name), allow: "a@example.com", require: "b@example.com"},
		{cap: string(name), allow: "bob"},
		{cap: string(name), require: "*"},
	} {
		if _, err := check(context.Background(), new(bytes.Buffer), fakeWhoIs{}, c, "100.64.0.1", irohtspolicy.Request{}); err == nil {
			t.Errorf("check(%+v) accepted an invalid configuration", c)
		}
	}
}

// check -trust decides through the trust file and prints every
// authority's answer.
func TestCheckTrust(t *testing.T) {
	who := fakeWhoIs{
		"100.64.0.1": peer("alice@example.com", false),
		"100.64.0.2": peer("bob@example.com", false),
	}
	for _, r := range who {
		r.CapMap = tailcfg.PeerCapMap{name: {`{"alpns":["irc"]}`, `{"alpns":["/iroh-gossip/1"]}`}}
	}
	trust := []byte(`{
	  "authorities": {
	    "corp": { "kind": "tailnet", "cap": "example.com/cap/iroh", "mode": "grant", "ceiling": "all" },
	    "me":   { "kind": "local", "mode": "require", "scope": [{"alpns": ["irc"]}], "allow": ["corp:alice@example.com"] },
	  },
	}`)
	tests := []struct {
		addr, alpn string
		want       bool
		out        string
	}{
		{"100.64.0.1", "irc", true, "me\trequire, in scope alpns=[irc]: allow corp:alice@example.com"},
		{"100.64.0.2", "irc", false, "required authority me refuses"},
		{"100.64.0.2", "/iroh-gossip/1", true, "me\trequire, out of scope"},
	}
	for _, tt := range tests {
		var buf bytes.Buffer
		ok, err := check(context.Background(), &buf, who, config{trust: trust}, tt.addr, irohtspolicy.Request{ALPN: tt.alpn})
		if err != nil {
			t.Fatal(err)
		}
		if ok != tt.want || !bytes.Contains(buf.Bytes(), []byte(tt.out)) {
			t.Errorf("%s %s: ok=%v, want %v; output lacks %q:\n%s", tt.addr, tt.alpn, ok, tt.want, tt.out, buf.String())
		}
	}
	for _, c := range []config{
		{trust: trust, cap: string(name)},
		{trust: trust, deny: "bob@example.com"},
		{trust: []byte(`{"authorities": {"corp": {"kind": "tailnet", "cap": "c", "mode": "require", "scope": "all"}}}`)},
	} {
		if _, err := check(context.Background(), new(bytes.Buffer), who, c, "100.64.0.1", irohtspolicy.Request{ALPN: "irc"}); err == nil {
			t.Errorf("check accepted %+v", c)
		}
	}
}
