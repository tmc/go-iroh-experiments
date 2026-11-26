package timeiroh

import (
	"cmp"
	"context"
	"crypto/rand"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
)

// DefaultSpread is the width of the window witness timestamps must agree
// within for [Client.Now] to combine them into a proof.
const DefaultSpread = 5 * time.Second

// A Proof is a set of witness timestamps that agree within a spread bound.
// If any one of them is honest, time is at least Lower, the earliest of
// the witnessed times. A proof whose timestamps bind a nonce the verifier
// chose also shows the readings were taken after that nonce was created.
type Proof struct {
	Timestamps []Timestamp
	Lower      time.Time
}

// Verify reports whether the proof is a set of at least k timestamps by
// distinct witnesses drawn from witnesses, all signed, all agreeing within
// spread, with Lower the earliest of them.
func (p Proof) Verify(witnesses []key.EndpointID, k int, spread time.Duration) error {
	if len(p.Timestamps) < k {
		return fmt.Errorf("%w: proof carries %d timestamps, need %d", ErrThreshold, len(p.Timestamps), k)
	}
	known := make(map[key.EndpointID]bool, len(witnesses))
	for _, id := range witnesses {
		known[id] = true
	}
	seen := make(map[key.EndpointID]bool, len(p.Timestamps))
	for _, ts := range p.Timestamps {
		if err := ts.Verify(); err != nil {
			return err
		}
		if !known[ts.Witness] {
			return fmt.Errorf("timeiroh: timestamp by unknown witness %s", ts.Witness.Short())
		}
		if seen[ts.Witness] {
			return fmt.Errorf("timeiroh: witness %s appears twice in the proof", ts.Witness.Short())
		}
		seen[ts.Witness] = true
	}
	got, ok := selectProof(slices.Clone(p.Timestamps), k, spread)
	if !ok {
		return fmt.Errorf("%w: no %d timestamps agree within %v", ErrThreshold, k, spread)
	}
	if !got.Lower.Equal(p.Lower) {
		return fmt.Errorf("timeiroh: proof states lower bound %s, timestamps give %s", p.Lower, got.Lower)
	}
	return nil
}

// A Client collects witness timestamps from a gossip topic. It reads the
// topic in the background from first use until the topic closes, so a
// topic belongs to at most one Client. A Client is safe for concurrent
// use.
type Client struct {
	topic     *gossip.Topic
	witnesses map[key.EndpointID]bool
	k         int
	spread    time.Duration
	start     func()

	mu       sync.Mutex
	observed map[key.EndpointID]Timestamp
	waiters  map[chan Timestamp]struct{}
}

// NewClient returns a client that accepts timestamps from witnesses and
// requires k of them agreeing within spread. A non-positive spread uses
// [DefaultSpread].
func NewClient(topic *gossip.Topic, witnesses []key.EndpointID, k int, spread time.Duration) *Client {
	if spread <= 0 {
		spread = DefaultSpread
	}
	c := &Client{
		topic:     topic,
		witnesses: make(map[key.EndpointID]bool, len(witnesses)),
		k:         k,
		spread:    spread,
		observed:  make(map[key.EndpointID]Timestamp),
		waiters:   make(map[chan Timestamp]struct{}),
	}
	for _, id := range witnesses {
		c.witnesses[id] = true
	}
	c.start = sync.OnceFunc(func() { go c.read() })
	return c
}

// Now requests fresh timestamps with a random nonce and returns a proof as
// soon as k witnesses have answered with times agreeing within the spread.
// It returns ErrThreshold, wrapping the context error, if ctx ends first.
func (c *Client) Now(ctx context.Context) (Proof, error) {
	c.start()
	var nonce [NonceSize]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return Proof{}, fmt.Errorf("timeiroh: generate nonce: %w", err)
	}
	ch := make(chan Timestamp, 32)
	c.mu.Lock()
	c.waiters[ch] = struct{}{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.waiters, ch)
		c.mu.Unlock()
	}()
	if err := c.topic.Broadcast(ctx, envelope(envRequest, nonce[:])); err != nil {
		return Proof{}, fmt.Errorf("timeiroh: broadcast timestamp request: %w", err)
	}
	return c.collect(ctx, nonce, ch)
}

// collect is the regeneratable core of Now: it gathers timestamps bound to
// nonce until k of them agree within the spread.
func (c *Client) collect(ctx context.Context, nonce [NonceSize]byte, ch <-chan Timestamp) (Proof, error) {
	seen := make(map[key.EndpointID]Timestamp)
	for {
		if p, ok := selectProof(slices.Collect(maps.Values(seen)), c.k, c.spread); ok {
			return p, nil
		}
		select {
		case <-ctx.Done():
			return Proof{}, fmt.Errorf("%w: %d answered, %d agree within %v: %w", ErrThreshold, len(seen), c.k, c.spread, ctx.Err())
		case ts := <-ch:
			if ts.Nonce == nonce {
				seen[ts.Witness] = ts
			}
		}
	}
}

// Observed returns a proof built from the timestamps witnesses have
// published on the topic without being asked. It reports false until k of
// them agree within the spread. Unlike [Client.Now] the result carries no
// nonce, so it bounds time from below but not from above.
func (c *Client) Observed() (Proof, bool) {
	c.start()
	c.mu.Lock()
	defer c.mu.Unlock()
	return selectProof(slices.Collect(maps.Values(c.observed)), c.k, c.spread)
}

// read forwards verified timestamps from known witnesses to Observed and
// to any waiting Now. It returns when the topic closes.
func (c *Client) read() {
	for ev, err := range c.topic.Events() {
		if err != nil || ev.Kind != gossip.Received {
			continue
		}
		kind, payload, ok := openEnvelope(ev.Content)
		if !ok || kind != envTimestamp {
			continue
		}
		var ts Timestamp
		if err := ts.UnmarshalBinary(payload); err != nil {
			continue
		}
		if !c.witnesses[ts.Witness] || ts.Verify() != nil {
			continue
		}
		c.deliver(ts)
	}
}

// deliver records an unsolicited timestamp and hands every timestamp to
// waiting collectors. A collector that has fallen behind misses one and
// waits for the next.
func (c *Client) deliver(ts Timestamp) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ts.Nonce == [NonceSize]byte{} {
		if prev, ok := c.observed[ts.Witness]; !ok || ts.Time > prev.Time {
			c.observed[ts.Witness] = ts
		}
	}
	for ch := range c.waiters {
		select {
		case ch <- ts:
		default:
		}
	}
}

// selectProof returns the largest set of at least k timestamps whose times
// all fall within spread, preferring the earliest such set, and reports
// whether one exists. Timestamps from a witness whose clock sits outside
// the agreeing window are left out.
func selectProof(timestamps []Timestamp, k int, spread time.Duration) (Proof, bool) {
	if k < 1 || len(timestamps) < k {
		return Proof{}, false
	}
	slices.SortFunc(timestamps, func(a, b Timestamp) int { return cmp.Compare(a.Time, b.Time) })
	best, bestCount := -1, 0
	for i := range timestamps {
		j := i
		for j+1 < len(timestamps) && time.Duration(timestamps[j+1].Time-timestamps[i].Time)*time.Second <= spread {
			j++
		}
		if n := j - i + 1; n > bestCount {
			best, bestCount = i, n
		}
	}
	if bestCount < k {
		return Proof{}, false
	}
	window := slices.Clip(timestamps[best : best+bestCount])
	return Proof{Timestamps: window, Lower: window[0].At()}, true
}
