package directpath

import (
	"strings"
	"testing"
	"time"
)

var base = time.Date(2026, 9, 18, 12, 0, 0, 0, time.UTC)

// obsAt builds one synthetic observation. relayed selects the relay path when
// true and the direct path when false; unselected means no path is selected.
type obsAt struct {
	at        time.Duration
	mark      string
	unselect  bool
	relayed   bool
	pathRTT   time.Duration
	minRTT    time.Duration
	latestRTT time.Duration
	smoothed  time.Duration
	ptoDelta  uint64
	spurious  uint64
}

func (o obsAt) observation(seq int) Observation {
	paths := []PathSample{
		{ID: 0, Relayed: false, RTT: o.pathRTT, HasRTT: o.pathRTT != 0},
		{ID: 1, Relayed: true, RTT: o.pathRTT, HasRTT: o.pathRTT != 0},
	}
	if !o.unselect {
		if o.relayed {
			paths[1].Selected = true
		} else {
			paths[0].Selected = true
		}
	}
	return Observation{
		Seq:               seq,
		At:                base.Add(o.at),
		Elapsed:           o.at,
		Trigger:           Poll,
		Mark:              o.mark,
		Paths:             paths,
		MinRTT:            o.minRTT,
		LatestRTT:         o.latestRTT,
		SmoothedRTT:       o.smoothed,
		MeanDeviation:     o.smoothed / 4,
		PTODelta:          o.ptoDelta,
		SpuriousLossDelta: o.spurious,
	}
}

func observations(steps ...obsAt) []Observation {
	out := make([]Observation, 0, len(steps))
	for i, step := range steps {
		out = append(out, step.observation(i))
	}
	return out
}

const ms1 = time.Millisecond

func TestSummarize(t *testing.T) {
	tests := []struct {
		name   string
		obs    []Observation
		factor float64
		want   Summary
	}{
		{
			name:   "empty",
			obs:    nil,
			factor: 2,
			want:   Summary{Factor: 2},
		},
		{
			name: "unmarked run has totals but no transitions",
			obs: observations(
				obsAt{at: 0, minRTT: ms1, latestRTT: ms1},
				obsAt{at: 10 * ms1, minRTT: ms1, latestRTT: 2 * ms1, ptoDelta: 1, spurious: 2},
			),
			factor: 2,
			want: Summary{
				Factor:              2,
				Observations:        2,
				Duration:            10 * ms1,
				TotalPTOs:           1,
				TotalSpuriousLosses: 2,
			},
		},
		{
			name: "direct to relay",
			obs: observations(
				obsAt{at: 0, mark: "force-relay", minRTT: ms1, latestRTT: ms1, smoothed: ms1, pathRTT: ms1},
				obsAt{at: 10 * ms1, minRTT: ms1, latestRTT: 9 * ms1, smoothed: 2 * ms1, pathRTT: 9 * ms1, ptoDelta: 1},
				obsAt{at: 20 * ms1, relayed: true, minRTT: ms1, latestRTT: 40 * ms1, smoothed: 8 * ms1, pathRTT: 45 * ms1, ptoDelta: 2, spurious: 1},
				obsAt{at: 30 * ms1, relayed: true, minRTT: ms1, latestRTT: 30 * ms1, smoothed: 12 * ms1, pathRTT: 30 * ms1},
				obsAt{at: 40 * ms1, relayed: true, minRTT: ms1, latestRTT: ms1, smoothed: 10 * ms1, pathRTT: ms1},
			),
			factor: 2,
			want: Summary{
				Factor:              2,
				Observations:        5,
				Duration:            40 * ms1,
				TotalPTOs:           3,
				TotalSpuriousLosses: 1,
				Transitions: []Transition{{
					Mark:            "force-relay",
					MarkAt:          base,
					MarkElapsed:     0,
					Window:          40 * ms1,
					Samples:         5,
					From:            Direct,
					To:              Relay,
					Detected:        true,
					Detect:          20 * ms1,
					BaselineMinRTT:  ms1,
					Threshold:       2 * ms1,
					PeakLatestRTT:   40 * ms1,
					PeakSmoothedRTT: 12 * ms1,
					PeakPathRTT:     45 * ms1,
					ElevatedSamples: 3,
					ElevatedFor:     20 * ms1,
					PTOs:            3,
					SpuriousLosses:  1,
				}},
			},
		},
		{
			name: "two marked windows",
			obs: observations(
				obsAt{at: 0, mark: "force-relay", minRTT: ms1, latestRTT: ms1},
				obsAt{at: 10 * ms1, relayed: true, minRTT: ms1, latestRTT: 20 * ms1, ptoDelta: 2},
				obsAt{at: 20 * ms1, mark: "force-direct", relayed: true, minRTT: ms1, latestRTT: 20 * ms1},
				obsAt{at: 30 * ms1, minRTT: ms1, latestRTT: ms1, ptoDelta: 1},
			),
			factor: 2,
			want: Summary{
				Factor:              2,
				Observations:        4,
				Duration:            30 * ms1,
				TotalPTOs:           3,
				TotalSpuriousLosses: 0,
				Transitions: []Transition{
					{
						Mark: "force-relay", MarkAt: base, Window: 10 * ms1, Samples: 2,
						From: Direct, To: Relay, Detected: true, Detect: 10 * ms1,
						BaselineMinRTT: ms1, Threshold: 2 * ms1,
						PeakLatestRTT: 20 * ms1, ElevatedSamples: 1, PTOs: 2,
					},
					{
						Mark: "force-direct", MarkAt: base.Add(20 * ms1), MarkElapsed: 20 * ms1,
						Window: 10 * ms1, Samples: 2,
						From: Relay, To: Direct, Detected: true, Detect: 10 * ms1,
						BaselineMinRTT: ms1, Threshold: 2 * ms1,
						PeakLatestRTT: 20 * ms1, ElevatedSamples: 1, PTOs: 1,
					},
				},
			},
		},
		{
			name: "migration never happened",
			obs: observations(
				obsAt{at: 0, mark: "force-relay", minRTT: ms1, latestRTT: ms1},
				obsAt{at: 10 * ms1, minRTT: ms1, latestRTT: ms1},
			),
			factor: 2,
			want: Summary{
				Factor: 2, Observations: 2, Duration: 10 * ms1,
				Transitions: []Transition{{
					Mark: "force-relay", MarkAt: base, Window: 10 * ms1, Samples: 2,
					From: Direct, To: Direct, BaselineMinRTT: ms1, Threshold: 2 * ms1,
					PeakLatestRTT: ms1,
				}},
			},
		},
		{
			name: "no selected path",
			obs: observations(
				obsAt{at: 0, mark: "force-relay", unselect: true, minRTT: ms1, latestRTT: ms1},
				obsAt{at: 10 * ms1, relayed: true, minRTT: ms1, latestRTT: ms1},
			),
			factor: 2,
			want: Summary{
				Factor: 2, Observations: 2, Duration: 10 * ms1,
				Transitions: []Transition{{
					Mark: "force-relay", MarkAt: base, Window: 10 * ms1, Samples: 2,
					From: NoPath, To: Relay, Detected: true, Detect: 10 * ms1,
					BaselineMinRTT: ms1, Threshold: 2 * ms1, PeakLatestRTT: ms1,
				}},
			},
		},
		{
			name: "zero baseline elevates nothing",
			obs: observations(
				obsAt{at: 0, mark: "force-relay", latestRTT: 50 * ms1},
				obsAt{at: 10 * ms1, relayed: true, latestRTT: 50 * ms1},
			),
			factor: 2,
			want: Summary{
				Factor: 2, Observations: 2, Duration: 10 * ms1,
				Transitions: []Transition{{
					Mark: "force-relay", MarkAt: base, Window: 10 * ms1, Samples: 2,
					From: Direct, To: Relay, Detected: true, Detect: 10 * ms1,
					PeakLatestRTT: 50 * ms1,
				}},
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Summarize(tt.obs, tt.factor)
			if err != nil {
				t.Fatalf("Summarize: %v", err)
			}
			if got.Factor != tt.want.Factor || got.Observations != tt.want.Observations ||
				got.Duration != tt.want.Duration || got.TotalPTOs != tt.want.TotalPTOs ||
				got.TotalSpuriousLosses != tt.want.TotalSpuriousLosses {
				t.Errorf("summary = %+v, want %+v", got, tt.want)
			}
			if len(got.Transitions) != len(tt.want.Transitions) {
				t.Fatalf("transitions = %d, want %d: %+v", len(got.Transitions), len(tt.want.Transitions), got.Transitions)
			}
			for i, want := range tt.want.Transitions {
				if got.Transitions[i] != want {
					t.Errorf("transition %d =\n %+v\nwant\n %+v", i, got.Transitions[i], want)
				}
			}
		})
	}
}

func TestSummarizeRejectsFactor(t *testing.T) {
	for _, factor := range []float64{0, -1} {
		if _, err := Summarize(nil, factor); err == nil {
			t.Errorf("Summarize(nil, %v) succeeded, want error", factor)
		}
	}
}

func TestSummaryWriteText(t *testing.T) {
	obs := observations(
		obsAt{at: 0, mark: "force-relay", minRTT: ms1, latestRTT: ms1},
		obsAt{at: 10 * ms1, relayed: true, minRTT: ms1, latestRTT: 20 * ms1, ptoDelta: 4},
	)
	summary, err := Summarize(obs, 2)
	if err != nil {
		t.Fatal(err)
	}
	var buf strings.Builder
	if err := summary.WriteText(&buf); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"observations=2", "ptos=4", `mark="force-relay"`, "direct->relay", "detect=10.00ms"} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("summary text missing %q:\n%s", want, buf.String())
		}
	}
}

func TestObservationSelected(t *testing.T) {
	tests := []struct {
		name        string
		obs         Observation
		wantOK      bool
		wantRelayed bool
		wantPeak    time.Duration
	}{
		{name: "none", obs: Observation{}},
		{
			name:     "direct",
			obs:      obsAt{pathRTT: 3 * ms1}.observation(0),
			wantOK:   true,
			wantPeak: 3 * ms1,
		},
		{
			name:        "relay",
			obs:         obsAt{relayed: true, pathRTT: 7 * ms1}.observation(0),
			wantOK:      true,
			wantRelayed: true,
			wantPeak:    7 * ms1,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := tt.obs.Selected(); ok != tt.wantOK {
				t.Errorf("Selected ok = %v, want %v", ok, tt.wantOK)
			}
			if got := tt.obs.Relayed(); got != tt.wantRelayed {
				t.Errorf("Relayed = %v, want %v", got, tt.wantRelayed)
			}
			if got := tt.obs.PeakPathRTT(); got != tt.wantPeak {
				t.Errorf("PeakPathRTT = %v, want %v", got, tt.wantPeak)
			}
		})
	}
}
