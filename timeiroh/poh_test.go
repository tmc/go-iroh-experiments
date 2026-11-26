package timeiroh

import (
	"bytes"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// rehash replays a chain sequentially, the definition VerifyChain is an
// optimization of.
func rehash(chain []Entry) error {
	for i := range len(chain) - 1 {
		if err := verifyRun(chain[i], chain[i+1:i+2]); err != nil {
			return err
		}
	}
	return nil
}

func TestTickerChain(t *testing.T) {
	tk := NewTicker(testKey(t, 50), [32]byte{1}, 16)
	genesisEntry := tk.Genesis()
	if genesisEntry.Index != 0 {
		t.Fatalf("genesis index = %d, want 0", genesisEntry.Index)
	}
	var genesis [32]byte
	genesis[0] = 1
	if want := sha256.Sum256(genesis[:]); genesisEntry.Hash != want {
		t.Fatalf("genesis hash = %x, want %x", genesisEntry.Hash[:8], want[:8])
	}

	for range 4 {
		tk.step()
	}
	chain := tk.Chain()
	if len(chain) != 5 {
		t.Fatalf("chain has %d entries, want 5", len(chain))
	}
	for i, e := range chain {
		if want := uint64(i * 16); e.Index != want {
			t.Errorf("entry %d index = %d, want %d", i, e.Index, want)
		}
	}
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain = %v", err)
	}
	if err := rehash(chain); err != nil {
		t.Fatalf("sequential rehash = %v", err)
	}
	if index, hash := tk.Head(); index != 64 || hash != chain[4].Hash {
		t.Errorf("Head = %d %x, want 64 %x", index, hash[:8], chain[4].Hash[:8])
	}
}

// TestTickerChainSkippedTick checks the property the whole construction
// rests on: a chain that claims more elapsed ticks than were actually
// hashed does not rehash.
func TestTickerChainSkippedTick(t *testing.T) {
	tk := NewTicker(testKey(t, 51), [32]byte{2}, 8)
	for range 3 {
		tk.step()
	}
	chain := tk.Chain()

	tests := []struct {
		name   string
		damage func([]Entry)
	}{
		{"a tick claimed but not hashed", func(c []Entry) { c[2].Index++ }},
		{"a tick hashed but not claimed", func(c []Entry) { c[2].Index-- }},
		{"a hash replaced", func(c []Entry) { c[2].Hash[0] ^= 1 }},
		{"an entry dropped from the middle", func(c []Entry) { c[2] = c[3] }},
		{"indexes out of order", func(c []Entry) { c[1].Index, c[2].Index = c[2].Index, c[1].Index }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			damaged := make([]Entry, len(chain))
			copy(damaged, chain)
			tt.damage(damaged)
			if err := VerifyChain(damaged); err == nil {
				t.Fatal("VerifyChain = nil, want error")
			}
			if err := rehash(damaged); err == nil {
				t.Fatal("sequential rehash = nil, want error")
			}
		})
	}
}

// TestTickerRecordOrders checks that recorded events land at strictly
// increasing indexes and that the order is provable by rehashing.
func TestTickerRecordOrders(t *testing.T) {
	tk := NewTicker(testKey(t, 52), [32]byte{3}, 8)
	a, err := tk.Record([]byte("a"))
	if err != nil {
		t.Fatal(err)
	}
	tk.step()
	b, err := tk.Record([]byte("b"))
	if err != nil {
		t.Fatal(err)
	}
	if !(a.Index < b.Index) {
		t.Fatalf("event indexes %d and %d are not ordered", a.Index, b.Index)
	}
	chain := tk.Chain()
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain = %v", err)
	}

	var events [][]byte
	for _, e := range chain {
		if e.Event != nil {
			events = append(events, e.Event)
		}
	}
	if len(events) != 2 || !bytes.Equal(events[0], []byte("a")) || !bytes.Equal(events[1], []byte("b")) {
		t.Fatalf("recorded events = %q, want [a b]", events)
	}

	// The same event mixed in at a different position gives a different
	// chain, so an event cannot be moved without redoing the work.
	other := NewTicker(testKey(t, 52), [32]byte{3}, 8)
	other.step()
	if _, err := other.Record([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if other.Chain()[1].Hash == chain[1].Hash {
		t.Error("moving an event left the chain unchanged")
	}

	if _, err := tk.Record(nil); err == nil {
		t.Error("Record of an empty event = nil, want error")
	}
}

func TestSegmentRoundTrip(t *testing.T) {
	sk := testKey(t, 53)
	tk := NewTicker(sk, [32]byte{4}, 8)
	genesis := tk.Genesis()
	tk.step()
	if _, err := tk.Record([]byte("event")); err != nil {
		t.Fatal(err)
	}
	tk.step()

	tk.mu.Lock()
	data, err := tk.segment()
	tk.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	var seg Segment
	if err := seg.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if seg.Ticker != sk.Public().EndpointID() {
		t.Errorf("segment ticker = %v, want %v", seg.Ticker, sk.Public().EndpointID())
	}
	if seg.From != genesis.Index {
		t.Errorf("segment From = %d, want %d", seg.From, genesis.Index)
	}
	if len(seg.Entries) != 3 {
		t.Fatalf("segment carries %d entries, want 3", len(seg.Entries))
	}
	if err := VerifySegment(genesis, seg); err != nil {
		t.Fatalf("VerifySegment = %v", err)
	}
	again, err := seg.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Error("Segment.MarshalBinary is not a round trip")
	}

	tests := []struct {
		name   string
		prev   Entry
		damage func(*Segment)
	}{
		{"wrong starting entry", Entry{Index: 1}, nil},
		{"forged entry hash", genesis, func(s *Segment) { s.Entries[0].Hash[0] ^= 1 }},
		{"stripped event", genesis, func(s *Segment) { s.Entries[1].Event = nil }},
		{"restated To", genesis, func(s *Segment) { s.To++ }},
		{"flipped signature", genesis, func(s *Segment) {
			b := s.Sig.Bytes()
			b[0] ^= 1
			s.Sig = key.NewSignature(b)
		}},
		{"no entries", genesis, func(s *Segment) { s.Entries = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var damaged Segment
			if err := damaged.UnmarshalBinary(data); err != nil {
				t.Fatal(err)
			}
			if tt.damage != nil {
				tt.damage(&damaged)
			}
			if err := VerifySegment(tt.prev, damaged); err == nil {
				t.Fatal("VerifySegment = nil, want error")
			}
		})
	}
}

func TestSegmentUnmarshalBinaryErrors(t *testing.T) {
	tk := NewTicker(testKey(t, 54), [32]byte{5}, 8)
	tk.step()
	tk.mu.Lock()
	data, err := tk.segment()
	tk.mu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated", data[:len(data)-1]},
		{"trailing bytes", append(bytes.Clone(data), 0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var seg Segment
			if err := seg.UnmarshalBinary(tt.data); err == nil {
				t.Fatal("UnmarshalBinary = nil, want error")
			}
		})
	}
}

// TestVerifyChainParallel checks the parallel verifier against a
// sequential rehash of a chain of a million ticks.
func TestVerifyChainParallel(t *testing.T) {
	if testing.Short() {
		t.Skip("million-tick chain")
	}
	tk := NewTicker(testKey(t, 55), [32]byte{6}, DefaultBatch)
	for tk.chain[len(tk.chain)-1].Index < 1_000_000 {
		tk.step()
	}
	chain := tk.Chain()
	t.Logf("chain of %d ticks in %d recorded entries", chain[len(chain)-1].Index, len(chain))

	if err := rehash(chain); err != nil {
		t.Fatalf("sequential rehash = %v", err)
	}
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain = %v", err)
	}

	// Both verifiers must reject the same damage.
	chain[len(chain)/2].Hash[0] ^= 1
	if err := rehash(chain); err == nil {
		t.Fatal("sequential rehash of a damaged chain = nil, want error")
	}
	if err := VerifyChain(chain); err == nil {
		t.Fatal("VerifyChain of a damaged chain = nil, want error")
	}
}

// TestLocate places witnessed timestamps at known chain positions and
// checks the interval each position falls in.
func TestLocate(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	sk := testKey(t, 56)
	w := NewWitness(sk, nil)
	tk := NewTicker(testKey(t, 57), [32]byte{7}, 8)

	// Pin at three positions, ten seconds apart, with a plain batch and a
	// recorded event in between.
	var pinIndexes []uint64
	for i := range 3 {
		ts := Sign(sk, base.Add(time.Duration(i)*10*time.Second), [NonceSize]byte{})
		data, err := ts.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}
		e, err := tk.Record(data)
		if err != nil {
			t.Fatal(err)
		}
		pinIndexes = append(pinIndexes, e.Index)
		tk.step()
	}
	chain := tk.Chain()
	if err := VerifyChain(chain); err != nil {
		t.Fatalf("VerifyChain = %v", err)
	}
	stamps := Pins(chain, []key.EndpointID{w.ID()})
	if len(stamps) != 3 {
		t.Fatalf("Pins found %d timestamps, want 3", len(stamps))
	}

	tests := []struct {
		name          string
		index         uint64
		wantFrom      time.Time
		wantTo        time.Time
		wantFromIndex uint64
		wantToIndex   uint64
	}{
		{"on the first pin", pinIndexes[0], base, base.Add(10 * time.Second), pinIndexes[0], pinIndexes[1]},
		{"between the first two", pinIndexes[0] + 3, base, base.Add(10 * time.Second), pinIndexes[0], pinIndexes[1]},
		{"just before the second", pinIndexes[1] - 1, base, base.Add(10 * time.Second), pinIndexes[0], pinIndexes[1]},
		{"between the last two", pinIndexes[1] + 1, base.Add(10 * time.Second), base.Add(20 * time.Second), pinIndexes[1], pinIndexes[2]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Locate(chain, stamps, tt.index)
			if err != nil {
				t.Fatal(err)
			}
			if !got.From.Equal(tt.wantFrom) || !got.To.Equal(tt.wantTo) {
				t.Errorf("interval = [%s, %s], want [%s, %s]", got.From, got.To, tt.wantFrom, tt.wantTo)
			}
			if got.FromIndex != tt.wantFromIndex || got.ToIndex != tt.wantToIndex {
				t.Errorf("bracketing indexes = %d, %d, want %d, %d", got.FromIndex, got.ToIndex, tt.wantFromIndex, tt.wantToIndex)
			}
			if want := tt.index - tt.wantFromIndex; got.Hashes != want {
				t.Errorf("Hashes = %d, want %d", got.Hashes, want)
			}
			if !strings.Contains(got.String(), "sequential hashes") {
				t.Errorf("String() = %q", got.String())
			}
		})
	}

	t.Run("after the last pin", func(t *testing.T) {
		if _, err := Locate(chain, stamps, pinIndexes[2]+1); err == nil {
			t.Fatal("Locate past the last pin = nil, want error")
		}
	})
	t.Run("before the first pin", func(t *testing.T) {
		if _, err := Locate(chain, stamps, 0); err == nil {
			t.Fatal("Locate before the first pin = nil, want error")
		}
	})
	t.Run("no accepted timestamps", func(t *testing.T) {
		if _, err := Locate(chain, nil, pinIndexes[1]); err == nil {
			t.Fatal("Locate with no timestamps = nil, want error")
		}
	})
	t.Run("timestamps from another witness are not pins", func(t *testing.T) {
		if got := Pins(chain, []key.EndpointID{testKey(t, 58).Public().EndpointID()}); got != nil {
			t.Fatalf("Pins for an unrelated witness = %v, want none", got)
		}
	})
	t.Run("a forged timestamp is refused", func(t *testing.T) {
		bad := make([]Timestamp, len(stamps))
		copy(bad, stamps)
		bad[0].Time += 3600
		if _, err := Locate(chain, bad, pinIndexes[1]); err == nil {
			t.Fatal("Locate with a forged timestamp = nil, want error")
		}
	})
}

func TestCalibrate(t *testing.T) {
	if rate := Calibrate(1 << 16); rate <= 0 {
		t.Fatalf("Calibrate = %v, want a positive rate", rate)
	}
	if rate := Calibrate(0); rate != 0 {
		t.Errorf("Calibrate(0) = %v, want 0", rate)
	}
}

// TestSegmentsFitGossipFrame checks that a long backlog ships as several
// segments, each inside the default gossip frame, and that the segments
// reassemble into the chain the ticker recorded.
func TestSegmentsFitGossipFrame(t *testing.T) {
	tk := NewTicker(testKey(t, 59), [32]byte{8}, 8)
	for range 200 {
		tk.step()
	}
	// Events are larger than plain entries, so mix some in.
	for range 10 {
		if _, err := tk.Record(bytes.Repeat([]byte("e"), TimestampSize)); err != nil {
			t.Fatal(err)
		}
		tk.step()
	}

	prev := tk.Genesis()
	var got []Entry
	segments := 0
	for {
		tk.mu.Lock()
		data, err := tk.segment()
		tk.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		if data == nil {
			break
		}
		if len(data)+1 > 4096 {
			t.Fatalf("segment is %d bytes, over the 4096-byte gossip frame", len(data)+1)
		}
		var seg Segment
		if err := seg.UnmarshalBinary(data); err != nil {
			t.Fatal(err)
		}
		if err := VerifySegment(prev, seg); err != nil {
			t.Fatalf("segment %d: %v", segments, err)
		}
		got = append(got, seg.Entries...)
		prev = seg.Entries[len(seg.Entries)-1]
		segments++
	}
	if segments < 2 {
		t.Fatalf("backlog shipped in %d segments, want more than one", segments)
	}
	if want := tk.Chain()[1:]; len(got) != len(want) {
		t.Fatalf("segments carried %d entries, chain has %d", len(got), len(want))
	}
	t.Logf("%d entries shipped in %d segments", len(got), segments)
}
