package irohtspolicy

import (
	"strings"
	"testing"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

func TestGossipFilter(t *testing.T) {
	var ops, dev, anon gossip.TopicID
	copy(ops[:], "ops")
	copy(dev[:], "dev")
	copy(anon[:], "anon")
	names := map[gossip.TopicID]string{ops: "irc:#ops", dev: "irc:#dev"}
	name := func(t gossip.TopicID) (string, bool) { n, ok := names[t]; return n, ok }

	granted, ungranted, stranger := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	p := &Policy{WhoIs: testWhoIs(), Cap: testCap}
	add := func(id key.EndpointID, values ...string) {
		g, _ := Parse(capMap(values...), testCap)
		st := &connState{conn: new(iroh.Conn), alpn: gossip.ALPN, remote: id}
		st.set(irohtailnet.Identity{Login: "x@example.com"}, g)
		if p.conns == nil {
			p.conns = map[*iroh.Conn]*connState{}
		}
		p.conns[st.conn] = st
	}
	add(granted, `{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`)
	add(ungranted, `{"alpns":["/iroh-bytes/4"],"topics":["irc:#ops"]}`)
	f := p.GossipFilter(name)

	tests := []struct {
		name  string
		peer  key.EndpointID
		topic gossip.TopicID
		want  bool
	}{
		{"granted topic", granted, ops, true},
		{"other topic", granted, dev, false},
		{"unnamed topic", granted, anon, false},
		{"grant on another alpn", ungranted, ops, false},
		{"peer not yet connected may be dialed", stranger, ops, true},
		{"unnamed topic for unconnected peer", stranger, anon, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := f(tt.peer, tt.topic); got != tt.want {
				t.Fatalf("filter = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestGossipTopicName(t *testing.T) {
	var id gossip.TopicID
	id[0], id[31] = 0x9f, 0x01
	n, ok := GossipTopicName(id)
	if !ok || !strings.HasPrefix(n, "gossip:9f") || !strings.HasSuffix(n, "01") || len(n) != len("gossip:")+64 {
		t.Fatalf("GossipTopicName = %q, %v", n, ok)
	}
}
