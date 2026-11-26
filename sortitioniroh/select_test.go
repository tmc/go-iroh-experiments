package sortitioniroh

import (
	"fmt"
	"slices"
	"testing"
)

// transcript finalizes a transcript in which every member published.
func (b testBeacon) transcript(t *testing.T, anchor Digest) (Transcript, []MemberOutput) {
	t.Helper()
	c := NewCollector(b.roster, b.epoch.Context())
	outputs := make([]MemberOutput, len(b.members))
	for i := range b.members {
		outputs[i] = b.output(t, i)
		if err := c.Add(outputs[i]); err != nil {
			t.Fatal(err)
		}
	}
	transcript, err := c.Finalize(b.members[0], b.epoch.Deadline, anchor)
	if err != nil {
		t.Fatal(err)
	}
	return transcript, outputs
}

// TestSelectIsUniform checks that the permutation does not favor any
// candidate: over many draws, each of eight candidates comes first about as
// often as the others. The bound is loose; it catches a biased or constant
// ordering, not a subtle statistical defect.
func TestSelectIsUniform(t *testing.T) {
	b := newTestBeacon(t, 8)
	transcript, _ := b.transcript(t, Digest{})
	candidates := Candidates(transcript, nil)
	if len(candidates) != 8 {
		t.Fatalf("%d candidates, want 8", len(candidates))
	}
	const draws = 4000
	first := make(map[NodeID]int, len(candidates))
	for i := range draws {
		res, err := Committee(transcript, fmt.Sprintf("purpose-%d", i), 1, nil)
		if err != nil {
			t.Fatal(err)
		}
		first[res.Selected[0]]++
	}
	expected := float64(draws) / float64(len(candidates))
	chiSquare := 0.0
	for _, node := range candidates {
		d := float64(first[node]) - expected
		chiSquare += d * d / expected
	}
	// 7 degrees of freedom: the 0.999 quantile is about 24.3.
	if chiSquare > 24.3 {
		t.Fatalf("chi-square %.1f over %d draws: %v", chiSquare, draws, first)
	}
}

func TestSelectBindings(t *testing.T) {
	b := newTestBeacon(t, 5)
	transcript, _ := b.transcript(t, Digest{})
	req, candidates, err := Request(transcript, "witness", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	good, err := Select(transcript, req, candidates)
	if err != nil {
		t.Fatal(err)
	}
	if len(good.Selected) != 3 {
		t.Fatalf("selected %d, want 3", len(good.Selected))
	}
	// The candidate order the caller passes must not matter.
	reversed := slices.Clone(candidates)
	slices.Reverse(reversed)
	other, err := Select(transcript, req, reversed)
	if err != nil {
		t.Fatal(err)
	}
	if string(good.Canonical()) != string(other.Canonical()) {
		t.Fatalf("candidate order changed the draw: %v vs %v", good.Selected, other.Selected)
	}

	tests := []struct {
		name       string
		request    func(SelectionRequest) SelectionRequest
		candidates []NodeID
	}{
		{"more required than candidates", func(r SelectionRequest) SelectionRequest { r.Required = uint32(len(candidates) + 1); return r }, candidates},
		{"another candidate set", func(r SelectionRequest) SelectionRequest { return r }, candidates[:2]},
		{"duplicate candidate", func(r SelectionRequest) SelectionRequest { return r }, append(slices.Clone(candidates), candidates[0])},
		{"another transcript digest", func(r SelectionRequest) SelectionRequest { r.TranscriptDigest[0] ^= 1; return r }, candidates},
		{"another seed", func(r SelectionRequest) SelectionRequest { r.Seed[0] ^= 1; return r }, candidates},
		{"no purpose", func(r SelectionRequest) SelectionRequest { r.Purpose = ""; return r }, candidates},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Select(transcript, tt.request(req), tt.candidates); err == nil {
				t.Fatal("Select accepted an unbound request")
			}
		})
	}
}

// TestSelectSeesOnlyPublishedMembers checks that a member that withheld its
// output cannot be drawn, and that excluding a member removes it.
func TestSelectSeesOnlyPublishedMembers(t *testing.T) {
	b := newTestBeacon(t, 4)
	c := NewCollector(b.roster, b.epoch.Context())
	for i := range 3 {
		if err := c.Add(b.output(t, i)); err != nil {
			t.Fatal(err)
		}
	}
	transcript, err := c.Finalize(b.members[0], b.epoch.Deadline, Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if got := Candidates(transcript, nil); slices.Contains(got, b.node(3)) {
		t.Fatalf("withholding member %s is a candidate", b.node(3)[:8])
	}
	if got := Candidates(transcript, []NodeID{b.node(1)}); slices.Contains(got, b.node(1)) {
		t.Fatal("excluded member is a candidate")
	}
	if _, err := Committee(transcript, "witness", 4, nil); err == nil {
		t.Fatal("drew a committee larger than the candidate set")
	}
}

// TestAnchorChangesTheDraw checks the version-2 extension end to end: with an
// anchor the seed differs, so the committee differs, while the unanchored draw
// is unchanged.
func TestAnchorChangesTheDraw(t *testing.T) {
	b := newTestBeacon(t, 6)
	plain, _ := b.transcript(t, Digest{})
	anchored, _ := b.transcript(t, Digest{0x5e, 0xed})
	if plain.Seed == anchored.Seed {
		t.Fatal("the anchor did not change the seed")
	}
	same, _ := b.transcript(t, Digest{})
	if same.Seed != plain.Seed {
		t.Fatal("an unanchored epoch is not reproducible")
	}
	first, err := Committee(plain, "witness", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	second, err := Committee(anchored, "witness", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Equal(first.Selected, second.Selected) {
		t.Log("anchored and unanchored draws coincide; with 6 candidates that happens by chance")
	}
	if first.RequestDigest == second.RequestDigest {
		t.Fatal("the request does not bind the transcript it draws from")
	}
}
