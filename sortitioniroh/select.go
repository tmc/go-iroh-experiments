package sortitioniroh

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// Candidates returns the members eligible for a draw against t: those the
// transcript records as published, minus exclude, in canonical order. One
// endpoint yields one candidate, so running many endpoints buys nothing beyond
// what the roster authority enrolled.
func Candidates(t Transcript, exclude []NodeID) []NodeID {
	var out []NodeID
	for _, m := range t.Members {
		if m.Status != Published || slices.Contains(exclude, m.NodeID) {
			continue
		}
		out = append(out, m.NodeID)
	}
	slices.Sort(out)
	return out
}

// CandidateSetDigest returns the canonical commitment to a candidate set. The
// set is sorted first, so the digest does not depend on the caller's order.
func CandidateSetDigest(candidates []NodeID) (Digest, error) {
	sorted := slices.Clone(candidates)
	slices.Sort(sorted)
	e := encoder{}
	e.u32(uint32(len(sorted)))
	for i, id := range sorted {
		if id == "" || i > 0 && sorted[i-1] == id {
			return Digest{}, fmt.Errorf("%w: candidate set", ErrMalformed)
		}
		e.string(string(id))
	}
	return domain(candidateSetDomain, e.b), nil
}

// Select draws a committee: it permutes the candidates by one equal ticket
// each, derived from the transcript seed and the request digest, and takes the
// first Required of them. It is a pure function of its arguments, so anyone
// holding the transcript and the request can recompute the same committee.
//
// Select checks that the request binds to t and to the candidate set, but not
// that t itself is sound; call [Verify] for that.
func Select(t Transcript, req SelectionRequest, candidates []NodeID) (SelectionResult, error) {
	if err := t.validate(); err != nil {
		return SelectionResult{}, err
	}
	if err := req.validate(); err != nil {
		return SelectionResult{}, err
	}
	if req.TranscriptDigest != t.BindingDigest() || req.Seed != t.Seed {
		return SelectionResult{}, fmt.Errorf("%w: request does not bind this transcript", ErrMalformed)
	}
	setDigest, err := CandidateSetDigest(candidates)
	if err != nil {
		return SelectionResult{}, err
	}
	if setDigest != req.CandidateSetDigest {
		return SelectionResult{}, fmt.Errorf("%w: candidate-set digest", ErrMalformed)
	}
	if int(req.Required) > len(candidates) {
		return SelectionResult{}, fmt.Errorf("%w: %d candidates for %d required", ErrMalformed, len(candidates), req.Required)
	}
	requestDigest := req.Digest()
	base := domain(selectDomain, t.Seed[:], requestDigest[:])
	ordered := slices.Clone(candidates)
	slices.SortFunc(ordered, func(a, b NodeID) int {
		x, y := ticket(base, a), ticket(base, b)
		if c := bytes.Compare(x[:], y[:]); c != 0 {
			return c
		}
		return strings.Compare(string(a), string(b))
	})
	return SelectionResult{
		Version:            Version1,
		RequestDigest:      requestDigest,
		CandidateSetDigest: setDigest,
		Selected:           slices.Clone(ordered[:req.Required]),
	}, nil
}

// ticket returns one candidate's ticket under a draw.
func ticket(base Digest, node NodeID) Digest {
	return domain(ticketDomain, base[:], []byte(node))
}
