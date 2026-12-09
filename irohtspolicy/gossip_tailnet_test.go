//go:build topicfilter

// This test needs gossip.WithTopicFilter, which is not in go-iroh
// v0.6.0. Run it against a go-iroh that has it:
//
//	GOWORK=/path/to/topicfilter.work go test -tags topicfilter -run TestGossipOverTailnet

package irohtspolicy_test

import (
	"context"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tailcfg"
)

// A grant on irc:#ops lets two tailnet nodes be gossip neighbors on #ops
// and not on #dev, over one connection.
func TestGossipOverTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	value := tailcfg.RawMessage(`{"alpns":["` + gossip.ALPN + `"],"topics":["irc:#ops"]}`)
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {value}})
	sa, alc, _, _ := up(t, ctx, n, "a")
	sb, _, _, bIP := up(t, ctx, n, "b")
	waitCaps(t, ctx, alc, bIP, []tailcfg.RawMessage{value})

	var ops, dev gossip.TopicID
	copy(ops[:], "ops")
	copy(dev[:], "dev")
	names := map[gossip.TopicID]string{ops: "irc:#ops", dev: "irc:#dev"}
	name := func(t gossip.TopicID) (string, bool) { n, ok := names[t]; return n, ok }

	start := func(s *node) *gossip.Gossip {
		g := gossip.NewGossip(s.ep, gossip.WithTopicFilter(s.policy.GossipFilter(name)))
		r, err := s.policy.Router(s.ep, map[string]iroh.ProtocolHandler{gossip.ALPN: g.Handler()})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { r.Shutdown(context.Background()) })
		return g
	}
	a := newNode(t, ctx, sa, 0, gossip.ALPN)
	b := newNode(t, ctx, sb, 0, gossip.ALPN)
	ga, gb := start(a), start(b)

	sub := func(g *gossip.Gossip, topic gossip.TopicID, boot ...*node) *gossip.Topic {
		var addrs = make([]netaddr.EndpointAddr, 0, len(boot))
		for _, n := range boot {
			addrs = append(addrs, n.ep.Addr())
		}
		tp, err := g.Subscribe(ctx, topic, addrs)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { tp.Close() })
		return tp
	}
	aOps, aDev := sub(ga, ops), sub(ga, dev)
	bDev, bOps := sub(gb, dev, a), sub(gb, ops, a)

	if err := bOps.Joined(ctx); err != nil {
		t.Fatalf("#ops: %v", err)
	}
	if err := bOps.Broadcast(ctx, []byte("hello #ops")); err != nil {
		t.Fatal(err)
	}
	for ev, err := range aOps.Events() {
		if err != nil {
			t.Fatal(err)
		}
		if ev.Kind == gossip.Received {
			if string(ev.Content) != "hello #ops" {
				t.Fatalf("#ops: got %q", ev.Content)
			}
			break
		}
	}
	time.Sleep(time.Second)
	for name, tp := range map[string]*gossip.Topic{"a #dev": aDev, "b #dev": bDev} {
		if nb := tp.Neighbors(); len(nb) != 0 {
			t.Errorf("%s: neighbors %v, want none: #dev is not granted", name, nb)
		}
	}
	if !a.policy.PeerAllows(b.ep.ID(), irohtspolicy.Request{ALPN: gossip.ALPN, Topic: "irc:#ops"}) {
		t.Error("a does not see b's #ops grant")
	}
}
