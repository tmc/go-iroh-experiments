package directpath

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

// fakePathConn is a [PathConn] whose snapshots and statistics a test drives
// directly, so the watcher can be exercised without a network.
type fakePathConn struct {
	watchErr error
	events   chan []iroh.PathInfo

	mu    sync.Mutex
	paths []iroh.PathInfo
	stats iroh.ConnStats
}

func (c *fakePathConn) Paths() []iroh.PathInfo {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.paths
}

func (c *fakePathConn) Stats() iroh.ConnStats {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.stats
}

func (c *fakePathConn) WatchPaths(context.Context) (<-chan []iroh.PathInfo, error) {
	if c.watchErr != nil {
		return nil, c.watchErr
	}
	return c.events, nil
}

func (c *fakePathConn) set(paths []iroh.PathInfo, stats iroh.ConnStats) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.paths, c.stats = paths, stats
}

func TestNewPathWatcher(t *testing.T) {
	if _, err := NewPathWatcher(nil, time.Second); err == nil {
		t.Error("NewPathWatcher(nil) succeeded, want error")
	}
	w, err := NewPathWatcher(&fakePathConn{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if w.interval != DefaultWatchInterval {
		t.Errorf("interval = %v, want %v", w.interval, DefaultWatchInterval)
	}
}

func TestPathWatcherWatchError(t *testing.T) {
	w, err := NewPathWatcher(&fakePathConn{watchErr: errors.New("unavailable")}, time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Watch(context.Background()); err == nil {
		t.Fatal("Watch succeeded, want error")
	}
}

func TestPathWatcherSamples(t *testing.T) {
	direct := iroh.PathInfo{
		ID: 0, Validated: true, Selected: true,
		Addr: netaddr.NewCustomAddr(1, []byte("127.0.0.1:1")), HasAddr: true,
		RTT: time.Millisecond, HasRTT: true,
		BytesSent: 10, HasBytesSent: true,
	}
	relayed := iroh.PathInfo{ID: 1, Validated: true, Relayed: true}

	conn := &fakePathConn{events: make(chan []iroh.PathInfo, 1)}
	conn.set([]iroh.PathInfo{direct, relayed}, iroh.ConnStats{MinRTT: time.Millisecond, PTOs: 1})
	conn.events <- []iroh.PathInfo{direct, relayed}

	w, err := NewPathWatcher(conn, 5*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	obsCh, err := w.Watch(ctx)
	if err != nil {
		t.Fatal(err)
	}

	first := <-obsCh
	if first.Trigger != Event {
		t.Errorf("first trigger = %q, want %q", first.Trigger, Event)
	}
	if first.PTODelta != 0 {
		t.Errorf("first PTODelta = %d, want 0: the first sample has no predecessor", first.PTODelta)
	}
	if got, ok := first.Selected(); !ok || got.Relayed || got.Addr != "1_3132372e302e302e313a31" {
		t.Errorf("first selected = %+v, ok=%v", got, ok)
	}
	if first.Relayed() {
		t.Error("first observation reports a relayed selection")
	}

	// A later sample must carry the change in the probe-timeout counter, not
	// only its absolute value.
	conn.set([]iroh.PathInfo{direct, relayed}, iroh.ConnStats{MinRTT: time.Millisecond, PTOs: 4, SpuriousLosses: 2})
	w.Mark("forced")
	deadline := time.After(5 * time.Second)
	var sawMark, sawDelta bool
	for !sawMark || !sawDelta {
		select {
		case obs := <-obsCh:
			if obs.Mark == "forced" {
				sawMark = true
				if obs.Trigger != Marked {
					t.Errorf("marked trigger = %q, want %q", obs.Trigger, Marked)
				}
			}
			if obs.PTOs == 4 && !sawDelta {
				sawDelta = true
				if obs.PTODelta != 3 || obs.SpuriousLossDelta != 2 {
					t.Errorf("deltas = %d/%d, want 3/2", obs.PTODelta, obs.SpuriousLossDelta)
				}
			}
		case <-deadline:
			t.Fatalf("watcher did not report mark=%v delta=%v", sawMark, sawDelta)
		}
	}

	cancel()
	for range obsCh {
	}
}

func TestPathSamples(t *testing.T) {
	tests := []struct {
		name string
		in   []iroh.PathInfo
		want []PathSample
	}{
		{name: "empty"},
		{
			name: "unset optionals stay zero",
			in:   []iroh.PathInfo{{ID: 2, Validated: true, BytesSent: 99, LostPackets: 5}},
			want: []PathSample{{ID: 2, Validated: true}},
		},
		{
			name: "reported optionals are copied",
			in: []iroh.PathInfo{{
				ID: 3, Selected: true, Relayed: true,
				RTT: time.Second, HasRTT: true,
				BytesSent: 7, HasBytesSent: true,
				BytesReceived: 8, HasBytesReceived: true,
				LostPackets: 9, HasLoss: true,
			}},
			want: []PathSample{{
				ID: 3, Selected: true, Relayed: true,
				RTT: time.Second, HasRTT: true,
				BytesSent: 7, BytesReceived: 8, LostPackets: 9,
			}},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := pathSamples(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("samples = %d, want %d", len(got), len(tt.want))
			}
			for i := range got {
				if got[i] != tt.want[i] {
					t.Errorf("sample %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}
