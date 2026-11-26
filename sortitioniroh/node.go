package sortitioniroh

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"lukechampine.com/blake3"
)

// TopicID derives the gossip topic a beacon runs on. Every member, and every
// peer that wants to audit them, joins the same topic.
func TopicID(beaconID string) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256([]byte("sortitioniroh/beacon/v1\n" + beaconID)))
}

// Gossip envelope types. A topic message is one type byte followed by a
// canonical record: a member's VRF output, or a finalized transcript a peer
// announces so others can compare it with their own.
const (
	envMemberOutput = 0x01
	envTranscript   = 0x02
)

func envelope(kind byte, payload []byte) []byte {
	msg := make([]byte, 1+len(payload))
	msg[0] = kind
	copy(msg[1:], payload)
	return msg
}

// openEnvelope splits a topic message into its type byte and payload. It
// reports ok=false for empty or unknown-type messages, which peers ignore.
func openEnvelope(msg []byte) (kind byte, payload []byte, ok bool) {
	if len(msg) < 2 {
		return 0, nil, false
	}
	switch msg[0] {
	case envMemberOutput, envTranscript:
		return msg[0], msg[1:], true
	}
	return 0, nil, false
}

// A Node runs the per-epoch protocol over iroh: it publishes its own VRF
// output, collects everyone else's, finalizes a transcript at the epoch
// deadline, and draws committees from it. Every peer runs the same code; the
// roster authority has no role beyond writing the roster and the epoch header.
//
// A Node is safe for concurrent use.
type Node struct {
	ep  *iroh.Endpoint
	g   *gossip.Gossip
	src Source

	mu        sync.Mutex
	beacons   map[string]*beacon
	agreement map[uint64]map[NodeID]Digest
	evidence  map[uint64][]MemberOutput
}

// NewNode returns a node reading its roster from roster and speaking for the
// endpoint's key. Join a beacon before participating in it.
func NewNode(ep *iroh.Endpoint, g *gossip.Gossip, roster Source) *Node {
	return &Node{
		ep:        ep,
		g:         g,
		src:       roster,
		beacons:   make(map[string]*beacon),
		agreement: make(map[uint64]map[NodeID]Digest),
		evidence:  make(map[uint64][]MemberOutput),
	}
}

// ID returns the node id of the endpoint this node speaks for.
func (n *Node) ID() NodeID { return NewNodeID(n.ep.ID()) }

// Join subscribes to a beacon's gossip topic, bootstrapping from addrs. It is
// idempotent: a second Join of the same beacon keeps the first subscription.
// Messages are held from the moment Join returns, so an output broadcast
// before Collect runs is still collected.
func (n *Node) Join(ctx context.Context, beaconID string, bootstrap []netaddr.EndpointAddr) error {
	_, err := n.beacon(ctx, beaconID, bootstrap)
	return err
}

// Topic returns the joined gossip topic of a beacon, joining it if needed.
func (n *Node) Topic(ctx context.Context, beaconID string) (*gossip.Topic, error) {
	b, err := n.beacon(ctx, beaconID, nil)
	if err != nil {
		return nil, err
	}
	return b.topic, nil
}

// Close leaves every joined topic.
func (n *Node) Close() error {
	n.mu.Lock()
	beacons := n.beacons
	n.beacons = make(map[string]*beacon)
	n.mu.Unlock()
	var err error
	for _, b := range beacons {
		if closeErr := b.topic.Close(); closeErr != nil && err == nil {
			err = closeErr
		}
	}
	return err
}

// beacon returns the joined beacon, subscribing to its topic on first use.
func (n *Node) beacon(ctx context.Context, beaconID string, bootstrap []netaddr.EndpointAddr) (*beacon, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if b, ok := n.beacons[beaconID]; ok {
		return b, nil
	}
	topic, err := n.g.Subscribe(ctx, TopicID(beaconID), bootstrap)
	if err != nil {
		return nil, fmt.Errorf("subscribe to beacon %q: %w", beaconID, err)
	}
	b := &beacon{node: n, topic: topic, in: make(chan []byte, beaconBuffer), epochs: make(map[uint64]*collection)}
	go b.pump()
	go b.receive()
	n.beacons[beaconID] = b
	return b, nil
}

// A beacon is one joined gossip topic and the epochs being collected on it.
// Its dispatch goroutine routes every message to the collector of the epoch it
// names, so an output broadcast before a peer started collecting, and a
// transcript announced after that peer finished, both still count.
type beacon struct {
	node  *Node
	topic *gossip.Topic
	in    chan []byte

	mu      sync.Mutex
	epochs  map[uint64]*collection
	pending [][]byte // messages for epochs not being collected yet
}

// A collection is one epoch being collected on a beacon.
type collection struct {
	header EpochHeader
	roster Roster
	c      *Collector
}

// beaconBuffer bounds both the topic queue and the messages held for epochs
// that have not been opened locally yet. One epoch delivers one message per
// roster member, so this is many epochs of slack for a roster of realistic
// size.
const beaconBuffer = 1024

// open registers an epoch for collection, replaying anything already received
// for it. Collecting the same epoch twice keeps the first collector.
func (b *beacon) open(header EpochHeader, roster Roster) *collection {
	b.mu.Lock()
	defer b.mu.Unlock()
	if c, ok := b.epochs[header.Epoch]; ok {
		return c
	}
	c := &collection{header: header, roster: roster, c: NewCollector(roster, header.Context())}
	b.epochs[header.Epoch] = c
	kept := b.pending[:0]
	for _, msg := range b.pending {
		if !b.deliverLocked(msg) {
			kept = append(kept, msg)
		}
	}
	b.pending = kept
	return c
}

// pump feeds the topic's events into the dispatch queue until the topic
// closes.
func (b *beacon) pump() {
	defer close(b.in)
	for ev, err := range b.topic.Events() {
		if err != nil || ev.Kind != gossip.Received {
			continue
		}
		b.enqueue(ev.Content)
	}
}

// receive dispatches queued messages until the topic closes.
func (b *beacon) receive() {
	for msg := range b.in {
		b.mu.Lock()
		if !b.deliverLocked(msg) {
			if len(b.pending) == beaconBuffer {
				b.pending = b.pending[1:]
			}
			b.pending = append(b.pending, msg)
		}
		b.mu.Unlock()
	}
}

// deliverLocked routes one message to the collection it names and reports
// whether one was open for it. It runs with b.mu held.
func (b *beacon) deliverLocked(msg []byte) bool {
	kind, payload, ok := openEnvelope(msg)
	if !ok {
		return true // unknown message types are dropped, not held
	}
	switch kind {
	case envMemberOutput:
		out, err := ParseMemberOutput(payload)
		if err != nil {
			return true
		}
		c, ok := b.epochs[out.Epoch]
		if !ok {
			return false
		}
		// A rejected output is not an error here: the collector records it as
		// invalid or equivocated, which is what the transcript reports.
		_ = c.c.Add(out)
	case envTranscript:
		t, err := ParseTranscript(payload)
		if err != nil {
			return true
		}
		c, ok := b.epochs[t.Epoch]
		if !ok {
			return false
		}
		if t.RosterDigest != c.roster.Digest() || !c.roster.Contains(t.Finalizer) {
			return true
		}
		if verify(t.Finalizer, t.SigningBytes(), t.Signature) != nil {
			return true
		}
		b.node.record(t)
	}
	return true
}

// enqueue buffers one message for dispatch, dropping the oldest rather than
// blocking the topic's event stream.
func (b *beacon) enqueue(msg []byte) {
	select {
	case b.in <- msg:
	default:
		select {
		case <-b.in:
		default:
		}
		select {
		case b.in <- msg:
		default:
		}
	}
}

// publish broadcasts a message and dispatches it here as well: gossip does not
// echo a peer's own broadcast back to it, and a member's transcript must record
// its own output like everyone else's.
func (b *beacon) publish(ctx context.Context, msg []byte) error {
	if err := b.topic.Broadcast(ctx, msg); err != nil {
		return err
	}
	b.enqueue(msg)
	return nil
}

// Participate publishes this node's VRF output for an epoch. The output is a
// proof over the epoch's beacon context, so it can neither be replayed into
// another epoch nor computed by anyone but this endpoint.
func (n *Node) Participate(ctx context.Context, epoch EpochHeader) error {
	roster, err := n.roster(ctx, epoch)
	if err != nil {
		return err
	}
	if !roster.Contains(n.ID()) {
		return fmt.Errorf("%w: %s is not a roster member", ErrMalformed, n.ID()[:8])
	}
	out, err := n.Output(epoch)
	if err != nil {
		return err
	}
	b, err := n.beacon(ctx, epoch.BeaconID, nil)
	if err != nil {
		return err
	}
	b.open(epoch, roster)
	return b.publish(ctx, envelope(envMemberOutput, out.Canonical()))
}

// publish broadcasts one beacon message and dispatches it locally.
func (n *Node) publish(ctx context.Context, beaconID string, msg []byte) error {
	b, err := n.beacon(ctx, beaconID, nil)
	if err != nil {
		return err
	}
	return b.publish(ctx, msg)
}

// Output returns this node's signed VRF output for an epoch without
// publishing it.
func (n *Node) Output(epoch EpochHeader) (MemberOutput, error) {
	return NewMemberOutput(n.ep.SecretKey(), epoch)
}

// Collect gathers outputs until the epoch deadline and returns the finalized
// transcript, which it also announces so peers can compare digests. Every peer
// that sees the same outputs finalizes the same transcript, so a digest
// mismatch means a partition, not an attack: every output is self-certifying.
func (n *Node) Collect(ctx context.Context, epoch EpochHeader) (Transcript, error) {
	roster, err := n.roster(ctx, epoch)
	if err != nil {
		return Transcript{}, err
	}
	b, err := n.beacon(ctx, epoch.BeaconID, nil)
	if err != nil {
		return Transcript{}, err
	}
	collection := b.open(epoch, roster)
	timer := time.NewTimer(time.Until(time.UnixMicro(int64(epoch.Deadline))))
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return Transcript{}, ctx.Err()
	case <-timer.C:
	}
	b.mu.Lock()
	t, err := collection.c.Finalize(n.ep.SecretKey(), epoch.Deadline, epoch.Anchor)
	evidence := collection.c.Evidence()
	b.mu.Unlock()
	if err != nil {
		return Transcript{}, err
	}
	n.mu.Lock()
	n.evidence[epoch.Epoch] = evidence
	n.mu.Unlock()
	n.record(t)
	if err := b.publish(ctx, envelope(envTranscript, t.Canonical())); err != nil {
		return Transcript{}, fmt.Errorf("announce transcript: %w", err)
	}
	return t, nil
}

// record notes the transcript digest a peer announced for an epoch.
func (n *Node) record(t Transcript) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.agreement[t.Epoch] == nil {
		n.agreement[t.Epoch] = make(map[NodeID]Digest)
	}
	n.agreement[t.Epoch][t.Finalizer] = t.EpochDigest()
}

// Agreement returns the epoch digest each peer announced for an epoch, keyed
// by the peer that finalized it. Peers that agree report one digest; more than
// one distinct digest means the peers saw different outputs.
func (n *Node) Agreement(epoch uint64) map[NodeID]Digest {
	n.mu.Lock()
	defer n.mu.Unlock()
	return maps.Clone(n.agreement[epoch])
}

// Evidence returns the outputs this node collected for an epoch, which is what
// an auditor needs alongside the transcript. It is empty before Collect.
func (n *Node) Evidence(epoch uint64) []MemberOutput {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.evidence[epoch])
}

// Committee draws the committee for one purpose from a finalized transcript:
// the published members, minus exclude, permuted by the transcript seed, with
// the first required taken. Every peer holding the transcript draws the same
// committee.
func (n *Node) Committee(t Transcript, purpose string, required int, exclude []key.EndpointID) (SelectionResult, error) {
	excluded := make([]NodeID, len(exclude))
	for i, id := range exclude {
		excluded[i] = NewNodeID(id)
	}
	return Committee(t, purpose, required, excluded)
}

// Committee draws a committee from a finalized transcript. It is the pure form
// of [Node.Committee]: given the same transcript and arguments, every caller
// derives the same request and the same result.
func Committee(t Transcript, purpose string, required int, exclude []NodeID) (SelectionResult, error) {
	req, candidates, err := Request(t, purpose, required, exclude)
	if err != nil {
		return SelectionResult{}, err
	}
	return Select(t, req, candidates)
}

// Request builds the selection request for a committee draw, and the candidate
// set it commits to. The request is derived from the transcript and the
// arguments alone, so an auditor recomputes it exactly.
func Request(t Transcript, purpose string, required int, exclude []NodeID) (SelectionRequest, []NodeID, error) {
	if purpose == "" {
		return SelectionRequest{}, nil, fmt.Errorf("%w: empty purpose", ErrMalformed)
	}
	if required <= 0 {
		return SelectionRequest{}, nil, fmt.Errorf("%w: required %d", ErrMalformed, required)
	}
	candidates := Candidates(t, exclude)
	setDigest, err := CandidateSetDigest(candidates)
	if err != nil {
		return SelectionRequest{}, nil, err
	}
	return SelectionRequest{
		Version:            Version1,
		TranscriptDigest:   t.BindingDigest(),
		Seed:               t.Seed,
		SessionID:          t.BeaconID,
		GenerationID:       strconv.FormatUint(t.Epoch, 10),
		Epoch:              t.Epoch,
		RosterDigest:       t.RosterDigest,
		Purpose:            purpose,
		StageID:            "sortitioniroh/v1",
		CandidateSetDigest: setDigest,
		Required:           uint32(required),
		Algorithm:          "uniform-permutation/v1",
	}, candidates, nil
}

// roster reads the roster and checks that the epoch header names it.
func (n *Node) roster(ctx context.Context, epoch EpochHeader) (Roster, error) {
	roster, err := n.src.Roster(ctx)
	if err != nil {
		return Roster{}, err
	}
	if epoch.RosterDigest != roster.Digest() {
		return Roster{}, fmt.Errorf("%w: epoch %d names another roster", ErrMalformed, epoch.Epoch)
	}
	if epoch.Suite != SuiteECVRF {
		return Roster{}, fmt.Errorf("%w: epoch suite %q", ErrMalformed, epoch.Suite)
	}
	return roster, nil
}
