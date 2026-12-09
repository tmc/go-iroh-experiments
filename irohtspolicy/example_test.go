package irohtspolicy_test

import (
	"fmt"

	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"tailscale.com/tailcfg"
)

// A peer's CapMap holds two values for the iroh capability. Each request
// must be allowed by one of them alone.
func ExampleGrant_Allows() {
	const name tailcfg.PeerCapability = "example.com/cap/iroh"
	cm := tailcfg.PeerCapMap{name: {
		`{"alpns": ["/iroh-gossip/1"], "topics": ["irc:#ops"]}`,
		`{"alpns": ["/iroh-bytes/4"], "ops": ["blobs/get"]}`,
	}}
	g, errs := irohtspolicy.Parse(cm, name)
	fmt.Println("skipped:", len(errs))
	for _, r := range []irohtspolicy.Request{
		{ALPN: "/iroh-gossip/1", Topic: "irc:#ops"},
		{ALPN: "/iroh-gossip/1", Topic: "irc:#dev"},
		{ALPN: "/iroh-bytes/4", Op: "blobs/get"},
		{ALPN: "/iroh-gossip/1", Op: "blobs/get", Topic: "irc:#ops"},
	} {
		fmt.Printf("%+v: %v\n", r, g.Allows(r))
	}
	// Output:
	// skipped: 0
	// {ALPN:/iroh-gossip/1 Op: Topic:irc:#ops}: true
	// {ALPN:/iroh-gossip/1 Op: Topic:irc:#dev}: false
	// {ALPN:/iroh-bytes/4 Op:blobs/get Topic:}: true
	// {ALPN:/iroh-gossip/1 Op:blobs/get Topic:irc:#ops}: false
}
