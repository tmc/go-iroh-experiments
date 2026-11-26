package agreementiroh

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// A Transport carries agreement messages between the nodes of one log.
// Broadcast reaches the other nodes; Messages yields what this node
// receives, which never includes its own broadcasts. Messages may drop
// duplicates and may deliver out of order; the protocol assumes neither.
//
// GossipTransport is the real one. MemoryBus is the in-process one that
// lets the agreement tests run without iroh.
type Transport interface {
	Broadcast(ctx context.Context, msg []byte) error
	Messages() <-chan []byte
}

// GossipTransport subscribes to a log's gossip topic and returns it as a
// Transport. Close it to leave the topic.
func GossipTransport(ctx context.Context, g *gossip.Gossip, genesis Genesis, bootstrap []netaddr.EndpointAddr) (*Topic, error) {
	topic, err := g.Subscribe(ctx, TopicID(genesis), bootstrap)
	if err != nil {
		return nil, fmt.Errorf("agreementiroh: subscribe: %w", err)
	}
	t := &Topic{topic: topic, out: make(chan []byte, 1024)}
	go t.forward()
	return t, nil
}

// A Topic is a gossip topic seen as a Transport.
type Topic struct {
	topic *gossip.Topic
	out   chan []byte
}

// Broadcast sends msg to the topic.
func (t *Topic) Broadcast(ctx context.Context, msg []byte) error {
	return t.topic.Broadcast(ctx, msg)
}

// Messages returns the topic's application messages.
func (t *Topic) Messages() <-chan []byte { return t.out }

// Joined waits until the topic has at least one neighbor.
func (t *Topic) Joined(ctx context.Context) error { return t.topic.Joined(ctx) }

// Close leaves the topic.
func (t *Topic) Close() error { return t.topic.Close() }

func (t *Topic) forward() {
	defer close(t.out)
	for ev, err := range t.topic.Events() {
		if err != nil {
			return
		}
		if ev.Kind != gossip.Received {
			continue
		}
		select {
		case t.out <- bytes.Clone(ev.Content):
		default: // a node that cannot keep up drops, as gossip itself would
		}
	}
}

// A MemoryBus is a set of in-process transports that deliver to each other
// directly. It is the substrate of the agreement tests and of the sim
// command: no sockets, no gossip overlay, every message delivered once.
type MemoryBus struct {
	mu    sync.Mutex
	ports []*memoryPort
	drop  func(from, to int, msg []byte) bool
}

// NewMemoryBus returns a bus with n transports.
func NewMemoryBus(n int) *MemoryBus {
	b := &MemoryBus{}
	for range n {
		b.ports = append(b.ports, &memoryPort{bus: b, in: make(chan []byte, 4096)})
	}
	for i, p := range b.ports {
		p.index = i
	}
	return b
}

// Transport returns the i'th transport.
func (b *MemoryBus) Transport(i int) Transport { return b.ports[i] }

// SetDrop installs a delivery filter. drop reports whether the message from
// port from to port to is lost; a nil filter delivers everything. Tests use
// it to partition the bus.
func (b *MemoryBus) SetDrop(drop func(from, to int, msg []byte) bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.drop = drop
}

type memoryPort struct {
	bus   *MemoryBus
	index int
	in    chan []byte
}

func (p *memoryPort) Messages() <-chan []byte { return p.in }

func (p *memoryPort) Broadcast(ctx context.Context, msg []byte) error {
	b := p.bus
	b.mu.Lock()
	ports, drop := b.ports, b.drop
	b.mu.Unlock()
	for _, q := range ports {
		if q == p || (drop != nil && drop(p.index, q.index, msg)) {
			continue
		}
		select {
		case q.in <- msg:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// ArbitraryVotes wraps tp so that every vote the node broadcasts carries an
// arbitrary value, re-signed with sk so that it verifies in every way but
// its content. It is the adversary of the tests and of the sim command: an
// account that holds stake, is drawn onto committees, and votes for
// nonsense.
func ArbitraryVotes(tp Transport, sk key.SecretKey) Transport {
	return arbitrary{Transport: tp, sk: sk}
}

type arbitrary struct {
	Transport
	sk key.SecretKey
}

func (a arbitrary) Broadcast(ctx context.Context, msg []byte) error {
	kind, payload, ok := openEnvelope(msg)
	if !ok || kind != kindVote {
		return a.Transport.Broadcast(ctx, msg)
	}
	var v Vote
	if err := v.UnmarshalBinary(payload); err != nil {
		return a.Transport.Broadcast(ctx, msg)
	}
	v.Value = derive("agreementiroh/v1/arbitrary", v.Value, v.Step)
	v.Sign(a.sk)
	data, err := v.MarshalBinary()
	if err != nil {
		return err
	}
	return a.Transport.Broadcast(ctx, envelope(kindVote, data))
}
