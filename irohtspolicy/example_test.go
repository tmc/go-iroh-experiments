package irohtspolicy_test

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh/iroh"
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

// Policy replaces irohtailnet.Admit: the tailnet policy file, not a local
// list, says who may connect and on which ALPN. Here an in-process test
// control server grants every device the ALPN irohtspolicy/test/a; with a
// real tailnet the same values come from a grant in the policy file.
func Example() {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	tailnet, err := newTestnet()
	if err != nil {
		log.Fatal(err)
	}
	defer tailnet.Close()
	tailnet.control.SetGlobalAppCaps(tailcfg.PeerCapMap{
		"example.com/cap/iroh": {`{"alpns": ["irohtspolicy/test/a"]}`},
	})

	open := func(name string, alpns ...string) (*iroh.Endpoint, *irohtspolicy.Policy) {
		srv, err := tailnet.node(ctx, name)
		if err != nil {
			log.Fatal(err)
		}
		t, err := irohtailnet.Listen(srv, 0)
		if err != nil {
			log.Fatal(err)
		}
		lc, _ := srv.LocalClient()
		policy := &irohtspolicy.Policy{WhoIs: lc, Cap: "example.com/cap/iroh"}
		go policy.Watch(ctx) // re-check live connections every 30s
		ep, err := iroh.Bind(ctx, append(irohtailnet.Options(t, policy), iroh.WithALPNs(alpns...))...)
		if err != nil {
			log.Fatal(err)
		}
		return ep, policy
	}
	server, policy := open("server", "irohtspolicy/test/a", "irohtspolicy/test/b")
	defer server.Shutdown(ctx)
	r, err := policy.Router(server, map[string]iroh.ProtocolHandler{
		"irohtspolicy/test/a": iroh.ProtocolHandlerFunc(echo),
		"irohtspolicy/test/b": iroh.ProtocolHandlerFunc(echo),
	})
	if err != nil {
		log.Fatal(err)
	}
	defer r.Shutdown(ctx)
	client, _ := open("client")
	defer client.Shutdown(ctx)

	for _, alpn := range []string{"irohtspolicy/test/a", "irohtspolicy/test/b"} {
		got, err := echoOnce(ctx, client, server, alpn, "hello")
		if err != nil {
			got = "refused"
		}
		fmt.Printf("%s: %s\n", alpn, got)
	}
	// Output:
	// irohtspolicy/test/a: hello
	// irohtspolicy/test/b: refused
}
