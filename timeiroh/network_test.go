package timeiroh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

const testService = "timeiroh.test/witnesses"

// testNode is one in-process iroh endpoint with gossip registered.
type testNode struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newTestNode(t *testing.T, ctx context.Context) *testNode {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	gg := gossip.NewGossip(ep)
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		t.Fatal(err)
	}
	n := &testNode{ep: ep, gossip: gg, router: router}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.router.Shutdown(ctx)
		n.gossip.Shutdown(ctx)
		_ = n.ep.Shutdown(ctx)
	})
	return n
}

func (n *testNode) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

func (n *testNode) join(t *testing.T, ctx context.Context, bootstrap []netaddr.EndpointAddr) *gossip.Topic {
	t.Helper()
	topic, err := n.gossip.Subscribe(ctx, TopicID(testService), bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = topic.Close() })
	return topic
}

// testClock is a clock that runs with the wall clock from a fixed base and
// can be stepped forward, standing in for the operators' clocks.
type testClock struct {
	base  time.Time
	start time.Time
	skew  atomic.Int64
}

func newTestClock(base time.Time) *testClock {
	return &testClock{base: base, start: time.Now()}
}

func (c *testClock) Now() time.Time {
	return c.base.Add(time.Since(c.start) + time.Duration(c.skew.Load()))
}

func (c *testClock) Advance(d time.Duration) { c.skew.Add(int64(d)) }

// TestNetworkWitnessedTime runs the whole experiment over loopback
// endpoints: three witnesses answer a nonce round trip and cosign a
// tlogiroh checkpoint, a freshness check accepts the cosigned checkpoint
// and then rejects it once the verifier's clock has moved past the limit,
// and a Proof of History ticker records the checkpoint between two
// witnessed timestamps it heard on the same topic.
func TestNetworkWitnessedTime(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	defer func(d time.Duration) { segmentInterval = d }(segmentInterval)
	segmentInterval = 200 * time.Millisecond
	clock := newTestClock(time.Now().Truncate(time.Second))
	defer func(f func() time.Time) { timeNow = f }(timeNow)
	timeNow = clock.Now

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Three witnesses, a ticker, and a client, each its own endpoint.
	witnessNodes := []*testNode{newTestNode(t, ctx), newTestNode(t, ctx), newTestNode(t, ctx)}
	tickerNode := newTestNode(t, ctx)
	clientNode := newTestNode(t, ctx)
	observerNode := newTestNode(t, ctx)

	bootstrap := []netaddr.EndpointAddr{witnessNodes[0].addr()}
	topics := make([]*gossip.Topic, 0, 5)
	witnessTopics := make([]*gossip.Topic, len(witnessNodes))
	for i, n := range witnessNodes {
		var boot []netaddr.EndpointAddr
		if i > 0 {
			boot = bootstrap
		}
		witnessTopics[i] = n.join(t, ctx, boot)
		topics = append(topics, witnessTopics[i])
	}
	tickerTopic := tickerNode.join(t, ctx, bootstrap)
	clientTopic := clientNode.join(t, ctx, bootstrap)
	observerTopic := observerNode.join(t, ctx, bootstrap)
	topics = append(topics, tickerTopic, clientTopic, observerTopic)
	for _, topic := range topics {
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("topic join: %v", err)
		}
	}

	witnesses := make([]*Witness, len(witnessNodes))
	ids := make([]key.EndpointID, len(witnessNodes))
	for i := range witnesses {
		witnesses[i] = NewWitness(testKey(t, byte(60+i)), clock.Now)
		ids[i] = witnesses[i].ID()
		go witnesses[i].Run(ctx, witnessTopics[i], 200*time.Millisecond)
	}

	ticker := NewTicker(testKey(t, 70), [32]byte{9}, DefaultBatch)
	go ticker.Run(ctx, tickerTopic)

	// A published segment must survive the wire and rehash.
	segments := make(chan Segment, 8)
	go func() {
		for content := range topicMessages(ctx, observerTopic) {
			kind, payload, ok := openEnvelope(content)
			if !ok || kind != envSegment {
				continue
			}
			var seg Segment
			if err := seg.UnmarshalBinary(payload); err == nil {
				select {
				case segments <- seg:
				default:
				}
			}
		}
	}()

	// A nonce round trip: two of the three witnesses are enough.
	client := NewClient(clientTopic, ids, 2, DefaultSpread)
	proof, err := client.Now(ctx)
	if err != nil {
		t.Fatalf("Now: %v", err)
	}
	if err := proof.Verify(ids, 2, DefaultSpread); err != nil {
		t.Fatalf("proof does not verify: %v", err)
	}
	if len(proof.Timestamps) < 2 {
		t.Fatalf("proof carries %d timestamps, want at least 2", len(proof.Timestamps))
	}
	want := proof.Timestamps[0].At()
	for _, ts := range proof.Timestamps {
		if ts.At().Before(want) {
			want = ts.At()
		}
	}
	if !proof.Lower.Equal(want) {
		t.Errorf("Lower = %s, want the earliest reading %s", proof.Lower, want)
	}
	t.Logf("Now: time is at least %s, witnessed by %d of %d", proof.Lower.Format(time.RFC3339), len(proof.Timestamps), len(ids))

	// Passive timestamps bound time without a request.
	if _, ok := client.Observed(); !ok {
		t.Error("Observed = false after a round trip; unsolicited timestamps did not arrive")
	}

	// A tlogiroh operator publishes a checkpoint and the witnesses cosign
	// it with their clock readings.
	skey, vkey, err := note.GenerateKey(rand.Reader, "timeiroh.test/log")
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	operator, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	op, err := tlogiroh.NewOperator("timeiroh.test/log", signer)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 5 {
		if _, err := op.Append(ctx, fmt.Appendf(nil, `{"entry":%d}`, i)); err != nil {
			t.Fatal(err)
		}
	}
	checkpoint, err := op.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cosigned := checkpoint
	for _, w := range witnesses {
		if cosigned, err = w.Cosign(cosigned); err != nil {
			t.Fatalf("cosign: %v", err)
		}
	}

	// The cosignature verifiers are ordinary note verifiers, so a
	// tlogiroh policy accepts them as witnesses unchanged.
	verifiers := make([]note.Verifier, len(ids))
	for i, id := range ids {
		if verifiers[i], err = NewVerifier(id); err != nil {
			t.Fatal(err)
		}
	}
	policy, err := tlogiroh.NewPolicy("timeiroh.test/log", operator, verifiers, 2)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := policy.Open(cosigned)
	if err != nil {
		t.Fatalf("tlogiroh policy rejects the cosigned checkpoint: %v", err)
	}
	if cp.Tree.N != 5 {
		t.Errorf("checkpoint tree size = %d, want 5", cp.Tree.N)
	}

	// Fresh accepts the checkpoint now and rejects it once the verifier's
	// clock has moved past the limit.
	fresh := Fresh(ids, 2, 2*time.Second)
	if err := fresh(cosigned); err != nil {
		t.Fatalf("Fresh right after cosigning = %v, want nil", err)
	}
	age, err := Age(cosigned, ids, 2)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("checkpoint age at the second-newest cosignature: %v", age)

	// The ticker orders the checkpoint against witnessed time.
	digest := sha256.Sum256(cosigned)
	entry, err := ticker.Record(digest[:])
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(30 * time.Second)
	var interval Interval
	var pins []Timestamp
	for {
		chain := ticker.Chain()
		pins = Pins(chain, ids)
		interval, err = Locate(chain, pins, entry.Index)
		// Locate reports the nearest pin on each side, so the bracket
		// itself may be within one witnessed second. Wait until the
		// chain has run past it into a later witnessed second, which is
		// what shows the ticker following a moving clock.
		if err == nil && pins[len(pins)-1].At().After(interval.To) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Locate never bracketed index %d: %v (%+v)", entry.Index, err, interval)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("chain pins %d witnessed timestamps spanning %s to %s", len(pins), pins[0].At().Format(time.RFC3339), pins[len(pins)-1].At().Format(time.RFC3339))
	if interval.FromIndex > entry.Index || interval.ToIndex <= entry.Index {
		t.Fatalf("interval %+v does not bracket index %d", interval, entry.Index)
	}
	if interval.To.Before(interval.From) {
		t.Errorf("interval runs backwards: %s to %s", interval.From, interval.To)
	}
	if interval.Hashes != entry.Index-interval.FromIndex {
		t.Errorf("Hashes = %d, want %d", interval.Hashes, entry.Index-interval.FromIndex)
	}
	t.Logf("checkpoint at %s", interval)

	// The chain the ticker published rehashes, and so does a segment
	// taken off the wire.
	chain := ticker.Chain()
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain: %v", err)
	}
	select {
	case seg := <-segments:
		var prev Entry
		found := false
		for _, e := range chain {
			if e.Index == seg.From {
				prev, found = e, true
				break
			}
		}
		if !found {
			t.Fatalf("segment continues from index %d, which is not a recorded entry", seg.From)
		}
		if err := VerifySegment(prev, seg); err != nil {
			t.Fatalf("VerifySegment: %v", err)
		}
		t.Logf("verified a %d-entry segment covering ticks %d to %d", len(seg.Entries), seg.From, seg.To)
	case <-time.After(10 * time.Second):
		t.Fatal("no segment arrived on the topic")
	}

	// Move every clock ten seconds on: the same cosigned checkpoint is
	// now stale even though nothing about it changed.
	clock.Advance(10 * time.Second)
	if err := fresh(cosigned); !errors.Is(err, ErrStale) {
		t.Fatalf("Fresh after advancing the clock = %v, want ErrStale", err)
	}
	t.Logf("after advancing the clock: %v", fresh(cosigned))
}
