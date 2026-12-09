package irohtspolicy

import (
	"encoding/hex"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
)

// GossipFilter returns a topic filter for gossip's WithTopicFilter option
// (not in go-iroh v0.6.0; see the README). It refuses a peer on a topic
// unless a live connection with the peer holds a grant allowing
// [gossip.ALPN] and the topic's name, which name returns; a topic name
// cannot give is refused. [GossipTopicName] names topics whose IDs are
// public.
//
// A peer with no connection yet is allowed, so that this node can dial
// it: every message from a peer arrives on a connection the Policy
// admitted and judges, and once the connection exists the grant decides
// both what this node accepts and what it sends. Gossip neighbors
// exchange messages both ways, so two nodes that both enforce a policy
// need grants toward each other.
//
// The filter controls neighbors, not origins: content a refused peer
// broadcasts can still arrive through an allowed neighbor.
func (p *Policy) GossipFilter(name func(gossip.TopicID) (string, bool)) func(key.EndpointID, gossip.TopicID) bool {
	return func(peer key.EndpointID, topic gossip.TopicID) bool {
		n, ok := name(topic)
		if !ok {
			return false
		}
		allowed, known := p.peerAllows(peer, Request{ALPN: gossip.ALPN, Topic: n})
		return allowed || !known
	}
}

// GossipTopicName returns the policy name of a topic whose ID is public:
// "gossip:" followed by the ID in lowercase hex.
func GossipTopicName(t gossip.TopicID) (string, bool) {
	return "gossip:" + hex.EncodeToString(t[:]), true
}
