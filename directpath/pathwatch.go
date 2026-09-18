package directpath

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tmc/go-iroh/iroh"
)

// DefaultWatchInterval is the poll cadence a [PathWatcher] uses when its
// interval is not set.
const DefaultWatchInterval = 25 * time.Millisecond

// Trigger names what caused an [Observation] to be sampled.
type Trigger string

const (
	// Event means the sample followed an [iroh.Conn.WatchPaths] snapshot.
	Event Trigger = "event"
	// Poll means the sample was taken on the watcher's own cadence.
	Poll Trigger = "poll"
	// Marked means the sample was requested by [PathWatcher.Mark].
	Marked Trigger = "mark"
)

// PathSample is one network path's state within an [Observation]. Durations
// are nanoseconds.
type PathSample struct {
	ID            uint32        `json:"id"`
	Addr          string        `json:"addr,omitempty"`
	Validated     bool          `json:"validated"`
	Selected      bool          `json:"selected"`
	Relayed       bool          `json:"relayed"`
	RTT           time.Duration `json:"rtt_ns,omitempty"`
	HasRTT        bool          `json:"has_rtt"`
	BytesSent     uint64        `json:"bytes_sent,omitempty"`
	BytesReceived uint64        `json:"bytes_received,omitempty"`
	LostPackets   uint64        `json:"lost_packets,omitempty"`
}

// Observation is one timestamped sample of a connection's paths and QUIC
// statistics. Durations are nanoseconds.
//
// PTOs and SpuriousLosses are the connection's cumulative counters.
// PTODelta and SpuriousLossDelta are their change since the previous
// observation, which is what a per-transition tally needs: the cumulative
// counters carry every earlier event as well.
type Observation struct {
	Seq     int           `json:"seq"`
	At      time.Time     `json:"at"`
	Elapsed time.Duration `json:"elapsed_ns"`
	Trigger Trigger       `json:"trigger"`
	// Mark is the label passed to [PathWatcher.Mark], empty otherwise.
	Mark  string       `json:"mark,omitempty"`
	Paths []PathSample `json:"paths"`

	MinRTT        time.Duration `json:"min_rtt_ns"`
	LatestRTT     time.Duration `json:"latest_rtt_ns"`
	SmoothedRTT   time.Duration `json:"smoothed_rtt_ns"`
	MeanDeviation time.Duration `json:"mean_deviation_ns"`

	PTOs              uint64 `json:"ptos"`
	PTODelta          uint64 `json:"pto_delta"`
	SpuriousLosses    uint64 `json:"spurious_losses"`
	SpuriousLossDelta uint64 `json:"spurious_loss_delta"`
}

// Selected returns the sample of the currently selected path. It reports false
// when no path is selected.
func (o Observation) Selected() (PathSample, bool) {
	for _, p := range o.Paths {
		if p.Selected {
			return p, true
		}
	}
	return PathSample{}, false
}

// Relayed reports whether the selected path uses a relay server. It reports
// false when no path is selected.
func (o Observation) Relayed() bool {
	p, ok := o.Selected()
	return ok && p.Relayed
}

// PeakPathRTT returns the largest RTT reported by any path in o.
func (o Observation) PeakPathRTT() time.Duration {
	var peak time.Duration
	for _, p := range o.Paths {
		if p.HasRTT && p.RTT > peak {
			peak = p.RTT
		}
	}
	return peak
}

// PathConn is the part of [iroh.Conn] that a [PathWatcher] observes.
type PathConn interface {
	Paths() []iroh.PathInfo
	WatchPaths(ctx context.Context) (<-chan []iroh.PathInfo, error)
	Stats() iroh.ConnStats
}

// PathWatcher samples a connection's paths and QUIC statistics together.
//
// It samples on three occasions: when the endpoint reports a path change, on
// its own interval, and when a caller marks the stream. Path events alone are
// too sparse to measure an RTT excursion, and smoothed RTT alone hides one, so
// every sample records the per-path RTTs, all four connection RTT estimates,
// and the probe-timeout counters.
//
// The zero value is not usable. Use [NewPathWatcher].
type PathWatcher struct {
	conn     PathConn
	interval time.Duration
	marks    chan string
}

// NewPathWatcher returns a watcher for conn sampling every interval. A
// non-positive interval means [DefaultWatchInterval].
func NewPathWatcher(conn PathConn, interval time.Duration) (*PathWatcher, error) {
	if conn == nil {
		return nil, errors.New("path watcher connection is nil")
	}
	if interval <= 0 {
		interval = DefaultWatchInterval
	}
	return &PathWatcher{conn: conn, interval: interval, marks: make(chan string, 8)}, nil
}

// Mark requests an immediate observation labelled text. It is the caller's
// record of when it did something to the connection, such as forcing a path
// change, so [Summarize] can measure from that instant. Mark does not block:
// it drops the label when the watcher is not keeping up.
func (w *PathWatcher) Mark(text string) {
	select {
	case w.marks <- text:
	default:
	}
}

// Watch samples conn until ctx is done or the connection closes, sending each
// observation on the returned channel. The channel is closed when sampling
// ends. The caller must receive from it, or the watcher blocks.
func (w *PathWatcher) Watch(ctx context.Context) (<-chan Observation, error) {
	events, err := w.conn.WatchPaths(ctx)
	if err != nil {
		return nil, fmt.Errorf("watch paths: %w", err)
	}
	out := make(chan Observation)
	go w.run(ctx, events, out)
	return out, nil
}

func (w *PathWatcher) run(ctx context.Context, events <-chan []iroh.PathInfo, out chan<- Observation) {
	defer close(out)
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	start := time.Now()
	var seq int
	var prevPTOs, prevSpurious uint64
	emit := func(paths []iroh.PathInfo, trigger Trigger, mark string) bool {
		stats := w.conn.Stats()
		obs := Observation{
			Seq:               seq,
			At:                time.Now(),
			Trigger:           trigger,
			Mark:              mark,
			Paths:             pathSamples(paths),
			MinRTT:            stats.MinRTT,
			LatestRTT:         stats.LatestRTT,
			SmoothedRTT:       stats.SmoothedRTT,
			MeanDeviation:     stats.MeanDeviation,
			PTOs:              stats.PTOs,
			SpuriousLosses:    stats.SpuriousLosses,
			PTODelta:          stats.PTOs - prevPTOs,
			SpuriousLossDelta: stats.SpuriousLosses - prevSpurious,
		}
		if seq == 0 {
			obs.PTODelta, obs.SpuriousLossDelta = 0, 0
		}
		obs.Elapsed = obs.At.Sub(start)
		prevPTOs, prevSpurious = stats.PTOs, stats.SpuriousLosses
		seq++
		select {
		case out <- obs:
			return true
		case <-ctx.Done():
			return false
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case paths, ok := <-events:
			if !ok {
				return
			}
			if !emit(paths, Event, "") {
				return
			}
		case mark := <-w.marks:
			if !emit(w.conn.Paths(), Marked, mark) {
				return
			}
		case <-ticker.C:
			if !emit(w.conn.Paths(), Poll, "") {
				return
			}
		}
	}
}

func pathSamples(paths []iroh.PathInfo) []PathSample {
	if len(paths) == 0 {
		return nil
	}
	out := make([]PathSample, 0, len(paths))
	for _, p := range paths {
		sample := PathSample{
			ID:        p.ID,
			Validated: p.Validated,
			Selected:  p.Selected,
			Relayed:   p.Relayed,
			RTT:       p.RTT,
			HasRTT:    p.HasRTT,
		}
		if p.HasAddr {
			sample.Addr = p.Addr.String()
		}
		if p.HasBytesSent {
			sample.BytesSent = p.BytesSent
		}
		if p.HasBytesReceived {
			sample.BytesReceived = p.BytesReceived
		}
		if p.HasLoss {
			sample.LostPackets = p.LostPackets
		}
		out = append(out, sample)
	}
	return out
}
