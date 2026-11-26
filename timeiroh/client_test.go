package timeiroh

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// witnessSet returns n deterministic witnesses and their endpoint ids.
func witnessSet(t *testing.T, n int, clocks []func() time.Time) ([]*Witness, []key.EndpointID) {
	t.Helper()
	witnesses := make([]*Witness, n)
	ids := make([]key.EndpointID, n)
	for i := range n {
		sk := testKey(t, byte(40+i))
		witnesses[i] = NewWitness(sk, clocks[i])
		ids[i] = witnesses[i].ID()
	}
	return witnesses, ids
}

// TestSelectProof covers the spread rule that turns a bag of witness
// readings into a proof: the largest set agreeing within the bound wins,
// outliers are dropped, and the lower bound is the earliest reading used.
func TestSelectProof(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	// Three witnesses: two agree, one reads 30 seconds off.
	offsets := []time.Duration{0, 2 * time.Second, 30 * time.Second}
	clocks := make([]func() time.Time, len(offsets))
	for i, d := range offsets {
		clocks[i] = fixedClock(base.Add(d))
	}
	witnesses, ids := witnessSet(t, len(offsets), clocks)
	stamps := make([]Timestamp, len(witnesses))
	for i, w := range witnesses {
		stamps[i] = w.Timestamp(testNonce(1))
	}

	tests := []struct {
		name      string
		in        []Timestamp
		k         int
		spread    time.Duration
		wantOK    bool
		wantLower time.Time
		wantUsed  []key.EndpointID
	}{
		{
			name: "two agree, outlier dropped", in: stamps, k: 2, spread: 5 * time.Second,
			wantOK: true, wantLower: base, wantUsed: ids[:2],
		},
		{
			name: "a wide spread takes everyone", in: stamps, k: 2, spread: time.Minute,
			wantOK: true, wantLower: base, wantUsed: ids,
		},
		{
			name: "all three cannot agree within the bound", in: stamps, k: 3, spread: 5 * time.Second,
			wantOK: false,
		},
		{
			name: "fewer responses than K", in: stamps[:1], k: 2, spread: 5 * time.Second,
			wantOK: false,
		},
		{
			name: "the outlier alone is not a proof", in: stamps[2:], k: 2, spread: 5 * time.Second,
			wantOK: false,
		},
		{
			name: "no responses", in: nil, k: 1, spread: 5 * time.Second,
			wantOK: false,
		},
		{
			name: "K below one is not a threshold", in: stamps, k: 0, spread: 5 * time.Second,
			wantOK: false,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := selectProof(append([]Timestamp(nil), tt.in...), tt.k, tt.spread)
			if ok != tt.wantOK {
				t.Fatalf("selectProof ok = %v, want %v", ok, tt.wantOK)
			}
			if !ok {
				return
			}
			if !got.Lower.Equal(tt.wantLower) {
				t.Errorf("Lower = %s, want %s", got.Lower, tt.wantLower)
			}
			if len(got.Timestamps) != len(tt.wantUsed) {
				t.Fatalf("used %d timestamps, want %d", len(got.Timestamps), len(tt.wantUsed))
			}
			used := make(map[key.EndpointID]bool, len(got.Timestamps))
			for _, ts := range got.Timestamps {
				used[ts.Witness] = true
			}
			for _, id := range tt.wantUsed {
				if !used[id] {
					t.Errorf("witness %s missing from the proof", id.Short())
				}
			}
		})
	}
}

// TestClientCollect drives the core of Now with injected clocks: the
// nonce filter, the K threshold, and the spread bound.
func TestClientCollect(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	clocks := []func() time.Time{
		fixedClock(base),
		fixedClock(base.Add(2 * time.Second)),
		fixedClock(base.Add(30 * time.Second)),
	}
	witnesses, ids := witnessSet(t, 3, clocks)
	nonce := testNonce(5)

	t.Run("K of N returns the earliest agreeing reading", func(t *testing.T) {
		c := NewClient(nil, ids, 2, 5*time.Second)
		ch := make(chan Timestamp, 4)
		// The outlier answers first; the proof must not include it.
		ch <- witnesses[2].Timestamp(nonce)
		ch <- witnesses[1].Timestamp(nonce)
		ch <- witnesses[0].Timestamp(nonce)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		p, err := c.collect(ctx, nonce, ch)
		if err != nil {
			t.Fatal(err)
		}
		if !p.Lower.Equal(base) {
			t.Errorf("Lower = %s, want %s", p.Lower, base)
		}
		if len(p.Timestamps) != 2 {
			t.Fatalf("proof carries %d timestamps, want 2", len(p.Timestamps))
		}
		for _, ts := range p.Timestamps {
			if ts.Witness == ids[2] {
				t.Error("the 30 s outlier is in the proof")
			}
		}
		if err := p.Verify(ids, 2, 5*time.Second); err != nil {
			t.Errorf("Proof.Verify = %v", err)
		}
	})

	t.Run("timestamps for another nonce do not count", func(t *testing.T) {
		c := NewClient(nil, ids, 2, 5*time.Second)
		ch := make(chan Timestamp, 4)
		ch <- witnesses[0].Timestamp(testNonce(9))
		ch <- witnesses[1].Timestamp(testNonce(9))
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, err := c.collect(ctx, nonce, ch); !errors.Is(err, ErrThreshold) {
			t.Fatalf("collect = %v, want ErrThreshold", err)
		}
	})

	t.Run("fewer than K responses", func(t *testing.T) {
		c := NewClient(nil, ids, 2, 5*time.Second)
		ch := make(chan Timestamp, 4)
		ch <- witnesses[0].Timestamp(nonce)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err := c.collect(ctx, nonce, ch)
		if !errors.Is(err, ErrThreshold) {
			t.Fatalf("collect = %v, want ErrThreshold", err)
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("collect error does not wrap the context error: %v", err)
		}
	})

	t.Run("only the outlier answers", func(t *testing.T) {
		c := NewClient(nil, ids, 2, 5*time.Second)
		ch := make(chan Timestamp, 4)
		ch <- witnesses[2].Timestamp(nonce)
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		if _, err := c.collect(ctx, nonce, ch); !errors.Is(err, ErrThreshold) {
			t.Fatalf("collect = %v, want ErrThreshold", err)
		}
	})
}

func TestProofVerify(t *testing.T) {
	base := time.Unix(1_700_000_000, 0).UTC()
	clocks := []func() time.Time{fixedClock(base), fixedClock(base.Add(time.Second))}
	witnesses, ids := witnessSet(t, 2, clocks)
	good := Proof{
		Timestamps: []Timestamp{witnesses[0].Timestamp(testNonce(1)), witnesses[1].Timestamp(testNonce(1))},
		Lower:      base,
	}
	stranger := NewWitness(testKey(t, 99), fixedClock(base))

	tests := []struct {
		name  string
		proof Proof
		ids   []key.EndpointID
	}{
		{"too few timestamps", Proof{Timestamps: good.Timestamps[:1], Lower: base}, ids},
		{"unknown witness", Proof{Timestamps: []Timestamp{good.Timestamps[0], stranger.Timestamp(testNonce(1))}, Lower: base}, ids},
		{"duplicate witness", Proof{Timestamps: []Timestamp{good.Timestamps[0], good.Timestamps[0]}, Lower: base}, ids},
		{"wrong lower bound", Proof{Timestamps: good.Timestamps, Lower: base.Add(time.Hour)}, ids},
	}
	if err := good.Verify(ids, 2, 5*time.Second); err != nil {
		t.Fatalf("Verify of a good proof = %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.proof.Verify(tt.ids, 2, 5*time.Second); err == nil {
				t.Fatal("Verify = nil, want error")
			}
		})
	}

	t.Run("tampered timestamp", func(t *testing.T) {
		bad := Proof{Timestamps: append([]Timestamp(nil), good.Timestamps...), Lower: base}
		bad.Timestamps[0].Time += 3600
		if err := bad.Verify(ids, 2, 5*time.Second); !errors.Is(err, ErrInvalidTimestamp) {
			t.Fatalf("Verify = %v, want ErrInvalidTimestamp", err)
		}
	})
}
