package timeiroh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"iter"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
)

// DefaultBatch is how many ticks a [Ticker] runs between recorded
// entries when it is given no batch size.
const DefaultBatch = 4096

// segmentInterval is the shortest time between publishing rounds. Recorded
// entries accumulate between rounds and ship together. Tests shorten it.
var segmentInterval = time.Second

// maxSegmentBody bounds the encoded size of a published segment so it fits
// in a gossip frame, whose default body limit is 4096 bytes. A publishing
// round emits as many segments as the backlog needs.
const maxSegmentBody = 3 << 10

// segmentHeader is the domain separator a segment signature covers.
const segmentHeader = "timeiroh/segment/v1\n"

// An Entry is a recorded position in a hash chain: after Index ticks the
// chain hash was Hash, and Event, when non-nil, is what was mixed into
// that tick.
type Entry struct {
	Index uint64
	Hash  [32]byte
	Event []byte
}

// A Segment is a signed run of recorded entries. From is the index of the
// entry the segment continues from, To the index of its last entry;
// verifying a segment means rehashing the ticks between them.
type Segment struct {
	Ticker  key.EndpointID
	From    uint64
	To      uint64
	Entries []Entry
	Sig     key.Signature
}

// A Ticker runs a Proof of History hash chain: tick zero is SHA-256 of a
// genesis value and each later tick is SHA-256 of the tick before it, with
// an event mixed in when one is recorded. Because each tick depends on the
// one before it, reaching index N costs N sequential hash evaluations on
// any machine. A Ticker is safe for concurrent use.
type Ticker struct {
	sk    key.SecretKey
	id    key.EndpointID
	batch uint64

	mu    sync.Mutex
	index uint64
	hash  [32]byte
	chain []Entry
	sent  int // entries already carried by a published segment
}

// NewTicker returns a ticker whose chain starts at SHA-256 of genesis,
// recording an entry every batch ticks. A zero batch uses [DefaultBatch].
func NewTicker(sk key.SecretKey, genesis [32]byte, batch uint64) *Ticker {
	if batch == 0 {
		batch = DefaultBatch
	}
	t := &Ticker{sk: sk, id: sk.Public().EndpointID(), batch: batch, hash: sha256.Sum256(genesis[:])}
	t.chain = []Entry{{Index: 0, Hash: t.hash}}
	t.sent = 1
	return t
}

// ID returns the ticker endpoint id, which signs its segments.
func (t *Ticker) ID() key.EndpointID { return t.id }

// Genesis returns the chain's first entry, the starting point a verifier
// needs before the first segment.
func (t *Ticker) Genesis() Entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.chain[0]
}

// Head returns the index and hash of the most recent tick.
func (t *Ticker) Head() (uint64, [32]byte) {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.index, t.hash
}

// Chain returns the entries recorded so far, oldest first.
func (t *Ticker) Chain() []Entry {
	t.mu.Lock()
	defer t.mu.Unlock()
	return slices.Clone(t.chain)
}

// Record mixes an event into the next tick and returns the entry recording
// it. The event is conventionally a hash of the thing being ordered.
func (t *Ticker) Record(event []byte) (Entry, error) {
	if len(event) == 0 {
		return Entry{}, errors.New("timeiroh: record: empty event")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.record(event), nil
}

// record advances one tick mixing event in and appends the entry. It runs
// with t.mu held.
func (t *Ticker) record(event []byte) Entry {
	t.advance(event)
	e := Entry{Index: t.index, Hash: t.hash, Event: bytes.Clone(event)}
	t.chain = append(t.chain, e)
	return e
}

// advance computes one tick, mixing event in when non-nil. It runs with
// t.mu held.
func (t *Ticker) advance(event []byte) {
	if event == nil {
		t.hash = sha256.Sum256(t.hash[:])
	} else {
		h := sha256.New()
		h.Write(t.hash[:])
		h.Write(event)
		copy(t.hash[:], h.Sum(nil))
	}
	t.index++
}

// Run drives the chain as fast as the machine allows, recording an entry
// every batch ticks, publishing the accumulated entries as signed segments
// on the gossip topic, and recording every witnessed [Timestamp] it hears
// there as an event, which is what pins chain positions to wall time. Run
// returns when ctx is done. The recorded chain grows for as long as it
// runs; size the batch to the machine, since 4096 ticks is a fraction of a
// millisecond on hardware with SHA-256 instructions.
func (t *Ticker) Run(ctx context.Context, topic *gossip.Topic) error {
	go t.pin(ctx, topic)
	next := time.Now()
	for ctx.Err() == nil {
		t.step()
		now := time.Now()
		if now.Before(next) {
			continue
		}
		next = now.Add(segmentInterval)
		for ctx.Err() == nil {
			t.mu.Lock()
			seg, err := t.segment()
			t.mu.Unlock()
			if err != nil {
				return err
			}
			if seg == nil {
				break
			}
			if err := topic.Broadcast(ctx, envelope(envSegment, seg)); err != nil && ctx.Err() == nil {
				return fmt.Errorf("timeiroh: broadcast segment: %w", err)
			}
		}
	}
	return ctx.Err()
}

// step runs one batch of plain ticks and records the entry it ends on.
func (t *Ticker) step() {
	t.mu.Lock()
	defer t.mu.Unlock()
	for range t.batch {
		t.advance(nil)
	}
	t.chain = append(t.chain, Entry{Index: t.index, Hash: t.hash})
}

// pin records the witnessed timestamps arriving on the topic as chain
// events. It returns when ctx is done or the topic closes.
func (t *Ticker) pin(ctx context.Context, topic *gossip.Topic) {
	for content := range topicMessages(ctx, topic) {
		kind, payload, ok := openEnvelope(content)
		if !ok || kind != envTimestamp {
			continue
		}
		var ts Timestamp
		if err := ts.UnmarshalBinary(payload); err != nil || ts.Verify() != nil {
			continue
		}
		t.mu.Lock()
		t.record(payload)
		t.mu.Unlock()
	}
}

// segment signs and encodes the next run of entries recorded since the
// last segment, at most maxSegmentBody bytes of them, or returns nil when
// there are none. It runs with t.mu held.
func (t *Ticker) segment() ([]byte, error) {
	if t.sent >= len(t.chain) {
		return nil, nil
	}
	// Fit as many entries as the frame allows, always at least one.
	const overhead = key.PublicKeySize + 16 + 10 + key.SignatureSize
	size, end := overhead, t.sent
	for end < len(t.chain) {
		cost := 10 + sha256.Size + 4 + len(t.chain[end].Event)
		if end > t.sent && size+cost > maxSegmentBody {
			break
		}
		size += cost
		end++
	}
	seg := Segment{
		Ticker:  t.id,
		From:    t.chain[t.sent-1].Index,
		To:      t.chain[end-1].Index,
		Entries: slices.Clone(t.chain[t.sent:end]),
	}
	body, err := seg.body()
	if err != nil {
		return nil, err
	}
	seg.Sig = t.sk.Sign(append([]byte(segmentHeader), body...))
	data, err := seg.MarshalBinary()
	if err != nil {
		return nil, err
	}
	t.sent = end
	return data, nil
}

// body encodes everything a segment signature covers.
func (s Segment) body() ([]byte, error) {
	if s.Ticker.IsZero() {
		return nil, errors.New("timeiroh: marshal segment: zero ticker key")
	}
	id := s.Ticker.Bytes()
	b := append([]byte{}, id[:]...)
	b = binary.BigEndian.AppendUint64(b, s.From)
	b = binary.BigEndian.AppendUint64(b, s.To)
	b = binary.AppendUvarint(b, uint64(len(s.Entries)))
	for _, e := range s.Entries {
		b = binary.AppendUvarint(b, e.Index)
		b = append(b, e.Hash[:]...)
		b = binary.AppendUvarint(b, uint64(len(e.Event)))
		b = append(b, e.Event...)
	}
	return b, nil
}

// MarshalBinary encodes the segment and its signature.
func (s Segment) MarshalBinary() ([]byte, error) {
	b, err := s.body()
	if err != nil {
		return nil, err
	}
	sig := s.Sig.Bytes()
	return append(b, sig[:]...), nil
}

// UnmarshalBinary decodes a segment encoded by MarshalBinary. It does not
// verify it; use [VerifySegment].
func (s *Segment) UnmarshalBinary(data []byte) error {
	const fixed = key.PublicKeySize + 16
	if len(data) < fixed+key.SignatureSize {
		return errors.New("timeiroh: malformed segment: too short")
	}
	body, sigBytes := data[:len(data)-key.SignatureSize], data[len(data)-key.SignatureSize:]
	id, err := key.EndpointIDFromSlice(body[:key.PublicKeySize])
	if err != nil {
		return fmt.Errorf("timeiroh: malformed segment: %w", err)
	}
	sig, err := key.SignatureFromSlice(sigBytes)
	if err != nil {
		return fmt.Errorf("timeiroh: malformed segment: %w", err)
	}
	rest := body[key.PublicKeySize:]
	from, to := binary.BigEndian.Uint64(rest), binary.BigEndian.Uint64(rest[8:])
	rest = rest[16:]
	n, size := binary.Uvarint(rest)
	if size <= 0 || n > uint64(len(rest)) {
		return errors.New("timeiroh: malformed segment: bad entry count")
	}
	rest = rest[size:]
	entries := make([]Entry, 0, n)
	for range n {
		index, size := binary.Uvarint(rest)
		if size <= 0 {
			return errors.New("timeiroh: malformed segment: bad entry index")
		}
		rest = rest[size:]
		if len(rest) < sha256.Size {
			return errors.New("timeiroh: malformed segment: truncated entry hash")
		}
		var e Entry
		e.Index = index
		copy(e.Hash[:], rest)
		rest = rest[sha256.Size:]
		length, size := binary.Uvarint(rest)
		if size <= 0 || length > uint64(len(rest)-size) {
			return errors.New("timeiroh: malformed segment: bad event length")
		}
		rest = rest[size:]
		if length > 0 {
			e.Event = bytes.Clone(rest[:length])
		}
		rest = rest[length:]
		entries = append(entries, e)
	}
	if len(rest) != 0 {
		return errors.New("timeiroh: malformed segment: trailing bytes")
	}
	s.Ticker, s.From, s.To, s.Entries, s.Sig = id, from, to, entries, sig
	return nil
}

// VerifySignature reports whether the segment carries a valid signature by
// the ticker it names. It says nothing about whether the entries rehash;
// use [VerifySegment] for that when the preceding entry is known, and
// [VerifyChain] over the entries when it is not.
func (s Segment) VerifySignature() error {
	body, err := s.body()
	if err != nil {
		return err
	}
	if err := s.Ticker.PublicKey().Verify(append([]byte(segmentHeader), body...), s.Sig); err != nil {
		return fmt.Errorf("timeiroh: verify segment by %s: %w", s.Ticker.Short(), err)
	}
	return nil
}

// VerifySegment checks the segment signature and rehashes the chain from
// prev through every entry the segment carries. prev must be the entry the
// segment continues from, whose index the segment names in From.
func VerifySegment(prev Entry, seg Segment) error {
	if err := seg.VerifySignature(); err != nil {
		return err
	}
	if seg.From != prev.Index {
		return fmt.Errorf("timeiroh: segment continues from index %d, given entry %d", seg.From, prev.Index)
	}
	if len(seg.Entries) == 0 {
		return errors.New("timeiroh: empty segment")
	}
	if err := verifyRun(prev, seg.Entries); err != nil {
		return err
	}
	if last := seg.Entries[len(seg.Entries)-1].Index; last != seg.To {
		return fmt.Errorf("timeiroh: segment ends at index %d, names %d", last, seg.To)
	}
	return nil
}

// VerifyChain rehashes a whole recorded chain, checking that each entry
// follows from the one before it. Gaps between recorded entries are
// independent, so they are rehashed in parallel.
func VerifyChain(chain []Entry) error {
	if len(chain) < 2 {
		return nil
	}
	gaps := len(chain) - 1
	workers := min(runtime.GOMAXPROCS(0), gaps)
	errs := make([]error, workers)
	var wg sync.WaitGroup
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := w; i < gaps; i += workers {
				if err := verifyRun(chain[i], chain[i+1:i+2]); err != nil {
					errs[w] = err
					return
				}
			}
		}()
	}
	wg.Wait()
	return errors.Join(errs...)
}

// verifyRun rehashes from prev through entries, in order.
func verifyRun(prev Entry, entries []Entry) error {
	hash, index := prev.Hash, prev.Index
	for _, e := range entries {
		if e.Index <= index {
			return fmt.Errorf("timeiroh: entry index %d does not follow %d", e.Index, index)
		}
		for range e.Index - index - 1 {
			hash = sha256.Sum256(hash[:])
		}
		if e.Event == nil {
			hash = sha256.Sum256(hash[:])
		} else {
			h := sha256.New()
			h.Write(hash[:])
			h.Write(e.Event)
			copy(hash[:], h.Sum(nil))
		}
		if hash != e.Hash {
			return fmt.Errorf("timeiroh: chain broken at index %d: hash %x, want %x", e.Index, hash[:8], e.Hash[:8])
		}
		index = e.Index
	}
	return nil
}

// Segments iterates the chain segments broadcast on the gossip topic,
// skipping messages of other kinds. It ends when ctx is done or the topic
// closes. Segments arrive unverified; check them with [VerifySegment].
func Segments(ctx context.Context, topic *gossip.Topic) iter.Seq[Segment] {
	return func(yield func(Segment) bool) {
		for content := range topicMessages(ctx, topic) {
			kind, payload, ok := openEnvelope(content)
			if !ok || kind != envSegment {
				continue
			}
			var seg Segment
			if err := seg.UnmarshalBinary(payload); err != nil {
				continue
			}
			if !yield(seg) {
				return
			}
		}
	}
}

// Calibrate runs n plain ticks and returns the rate in ticks per second.
// The rate bounds how much sequential work a chain position represents on
// this machine; it is not a clock, and a faster machine only shortens the
// lower bound a chain proves. A small n gives a noisy number.
func Calibrate(n uint64) float64 {
	var hash [32]byte
	start := time.Now()
	for range n {
		hash = sha256.Sum256(hash[:])
	}
	elapsed := time.Since(start)
	runtime.KeepAlive(hash)
	if elapsed <= 0 {
		return 0
	}
	return float64(n) / elapsed.Seconds()
}
