package main

import (
	"bytes"
	"context"
	"errors"
	"testing"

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
		ok, err := check(context.Background(), &buf, who, name, "100.64.0.1", tt.r)
		if err != nil || ok != tt.want {
			t.Fatalf("check(%+v) = %v, %v; want %v", tt.r, ok, err, tt.want)
		}
		for _, s := range []string{"alice@example.com", "skipped", tt.out} {
			if !bytes.Contains(buf.Bytes(), []byte(s)) {
				t.Errorf("output lacks %q:\n%s", s, buf.String())
			}
		}
	}
	if _, err := check(context.Background(), new(bytes.Buffer), who, name, "100.64.0.9", irohtspolicy.Request{}); err == nil {
		t.Error("check of an unknown peer succeeded")
	}
}
