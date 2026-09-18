package directpath

import (
	"errors"
	"fmt"
	"io"
	"time"
)

// DefaultElevationFactor is the multiple of the baseline minimum RTT above
// which [Summarize] counts a sample as elevated.
const DefaultElevationFactor = 2.0

// Path selection states reported by [Transition].
const (
	// Direct means the selected path does not use a relay server.
	Direct = "direct"
	// Relay means the selected path uses a relay server.
	Relay = "relay"
	// NoPath means no path was selected.
	NoPath = "none"
)

// Transition is what one marked window of observations measured. A window
// begins at a marked observation and ends at the sample before the next
// marked observation, or at the last observation.
//
// Durations are nanoseconds. Baselines are taken at the mark, not at the
// start of the connection.
type Transition struct {
	// Mark is the label the caller passed to [PathWatcher.Mark].
	Mark string `json:"mark"`
	// MarkAt is when the marked observation was sampled.
	MarkAt time.Time `json:"mark_at"`
	// MarkElapsed is MarkAt relative to the first observation.
	MarkElapsed time.Duration `json:"mark_elapsed_ns"`
	// Window is the time spanned by this window's observations.
	Window time.Duration `json:"window_ns"`
	// Samples is the number of observations in the window.
	Samples int `json:"samples"`

	// From is the selected path's relay status at the mark.
	From string `json:"from"`
	// To is the selected path's relay status once it changed, or From when it
	// never changed within the window.
	To string `json:"to"`
	// Detected reports whether the selected path's relay status changed within
	// the window.
	Detected bool `json:"detected"`
	// Detect is the time from the mark to the first observation whose selected
	// path's relay status differs from From. It is meaningful only when
	// Detected is true.
	Detect time.Duration `json:"detect_ns"`

	// BaselineMinRTT is the connection's MinRTT at the mark.
	BaselineMinRTT time.Duration `json:"baseline_min_rtt_ns"`
	// Threshold is BaselineMinRTT times the elevation factor.
	Threshold time.Duration `json:"threshold_ns"`
	// PeakLatestRTT is the largest LatestRTT observed in the window.
	PeakLatestRTT time.Duration `json:"peak_latest_rtt_ns"`
	// PeakSmoothedRTT is the largest SmoothedRTT observed in the window. It is
	// reported for comparison: smoothing damps the excursion PeakLatestRTT
	// shows.
	PeakSmoothedRTT time.Duration `json:"peak_smoothed_rtt_ns"`
	// PeakPathRTT is the largest per-path RTT observed in the window.
	PeakPathRTT time.Duration `json:"peak_path_rtt_ns"`

	// ElevatedSamples is the number of observations whose LatestRTT exceeded
	// Threshold.
	ElevatedSamples int `json:"elevated_samples"`
	// ElevatedFor spans the first to the last elevated observation. It is a
	// lower bound at the watcher's sampling resolution, and is zero when fewer
	// than two samples were elevated.
	ElevatedFor time.Duration `json:"elevated_for_ns"`

	// PTOs is the number of probe timeout alarms that fired during the window.
	PTOs uint64 `json:"ptos"`
	// SpuriousLosses is the number of packets declared lost during the window
	// that were later acknowledged.
	SpuriousLosses uint64 `json:"spurious_losses"`
}

// Summary is the measured result of one path-migration run.
type Summary struct {
	// Factor is the elevation factor the run was summarized with.
	Factor float64 `json:"elevation_factor"`
	// Observations is the number of samples summarized.
	Observations int `json:"observations"`
	// Duration spans the first to the last observation.
	Duration time.Duration `json:"duration_ns"`
	// Transitions is one entry per marked window, in order.
	Transitions []Transition `json:"transitions"`
	// TotalPTOs is the number of probe timeout alarms over all observations.
	TotalPTOs uint64 `json:"total_ptos"`
	// TotalSpuriousLosses is the number of spurious losses over all
	// observations.
	TotalSpuriousLosses uint64 `json:"total_spurious_losses"`
}

// Summarize measures each marked window in obs. factor is the multiple of a
// window's baseline MinRTT above which a sample counts as elevated; a
// non-positive factor is an error. obs must be in sampling order, as
// [PathWatcher] emits it.
func Summarize(obs []Observation, factor float64) (Summary, error) {
	if factor <= 0 {
		return Summary{}, errors.New("elevation factor is not positive")
	}
	summary := Summary{Factor: factor, Observations: len(obs)}
	if len(obs) == 0 {
		return summary, nil
	}
	summary.Duration = obs[len(obs)-1].At.Sub(obs[0].At)
	for _, o := range obs {
		summary.TotalPTOs += o.PTODelta
		summary.TotalSpuriousLosses += o.SpuriousLossDelta
	}
	for start := 0; start < len(obs); start++ {
		if obs[start].Mark == "" {
			continue
		}
		end := len(obs)
		for i := start + 1; i < len(obs); i++ {
			if obs[i].Mark != "" {
				end = i
				break
			}
		}
		summary.Transitions = append(summary.Transitions, summarizeWindow(obs[start:end], obs[0].At, factor))
		start = end - 1
	}
	return summary, nil
}

func summarizeWindow(window []Observation, origin time.Time, factor float64) Transition {
	mark := window[0]
	from := selectionState(mark)
	t := Transition{
		Mark:           mark.Mark,
		MarkAt:         mark.At,
		MarkElapsed:    mark.At.Sub(origin),
		Window:         window[len(window)-1].At.Sub(mark.At),
		Samples:        len(window),
		From:           from,
		To:             from,
		BaselineMinRTT: mark.MinRTT,
		Threshold:      time.Duration(float64(mark.MinRTT) * factor),
	}
	var firstElevated, lastElevated time.Time
	for _, o := range window {
		if !t.Detected && selectionState(o) != from {
			t.Detected = true
			t.To = selectionState(o)
			t.Detect = o.At.Sub(mark.At)
		}
		if o.LatestRTT > t.PeakLatestRTT {
			t.PeakLatestRTT = o.LatestRTT
		}
		if o.SmoothedRTT > t.PeakSmoothedRTT {
			t.PeakSmoothedRTT = o.SmoothedRTT
		}
		if peak := o.PeakPathRTT(); peak > t.PeakPathRTT {
			t.PeakPathRTT = peak
		}
		if t.Threshold > 0 && o.LatestRTT > t.Threshold {
			t.ElevatedSamples++
			if firstElevated.IsZero() {
				firstElevated = o.At
			}
			lastElevated = o.At
		}
		t.PTOs += o.PTODelta
		t.SpuriousLosses += o.SpuriousLossDelta
	}
	if t.ElevatedSamples > 1 {
		t.ElevatedFor = lastElevated.Sub(firstElevated)
	}
	return t
}

func selectionState(o Observation) string {
	p, ok := o.Selected()
	switch {
	case !ok:
		return NoPath
	case p.Relayed:
		return Relay
	default:
		return Direct
	}
}

// WriteText writes s to w in a human-readable form. Times are milliseconds.
func (s Summary) WriteText(w io.Writer) error {
	_, err := fmt.Fprintf(w, "observations=%d duration=%s ptos=%d spurious_losses=%d factor=%.1f\n",
		s.Observations, ms(s.Duration), s.TotalPTOs, s.TotalSpuriousLosses, s.Factor)
	if err != nil {
		return fmt.Errorf("write summary: %w", err)
	}
	for _, t := range s.Transitions {
		detect := "not detected"
		if t.Detected {
			detect = ms(t.Detect)
		}
		_, err := fmt.Fprintf(w, "mark=%q at=%s %s->%s detect=%s "+
			"min_rtt=%s threshold=%s peak_latest_rtt=%s peak_smoothed_rtt=%s peak_path_rtt=%s "+
			"elevated=%s(%d samples) ptos=%d spurious_losses=%d\n",
			t.Mark, ms(t.MarkElapsed), t.From, t.To, detect,
			ms(t.BaselineMinRTT), ms(t.Threshold), ms(t.PeakLatestRTT), ms(t.PeakSmoothedRTT), ms(t.PeakPathRTT),
			ms(t.ElevatedFor), t.ElevatedSamples, t.PTOs, t.SpuriousLosses)
		if err != nil {
			return fmt.Errorf("write summary: %w", err)
		}
	}
	return nil
}

func ms(d time.Duration) string {
	return fmt.Sprintf("%.2fms", float64(d)/float64(time.Millisecond))
}
