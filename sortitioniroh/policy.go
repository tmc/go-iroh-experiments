package sortitioniroh

import (
	"fmt"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// WitnessPolicy returns a tlogiroh policy whose witness set is the committee
// drawn in res, rather than a list fixed at configuration time. A checkpoint is
// accepted when the operator signed it and at least k of the drawn witnesses
// cosigned it, so the witnesses for an epoch are whoever the beacon chose and
// anyone can recompute that from the transcript.
//
// Every selected member must be a published member of t and must have a note
// verifier in keys, which maps a member's endpoint id to the log identity it
// cosigns with.
func WitnessPolicy(t Transcript, res SelectionResult, origin string, operator note.Verifier, keys map[key.EndpointID]note.Verifier, k int) (tlogiroh.Policy, error) {
	if err := t.validate(); err != nil {
		return tlogiroh.Policy{}, err
	}
	if res.Version != Version1 || len(res.Selected) == 0 {
		return tlogiroh.Policy{}, fmt.Errorf("%w: selection result", ErrMalformed)
	}
	published := make(map[NodeID]bool, len(t.Members))
	for _, m := range t.Members {
		if m.Status == Published {
			published[m.NodeID] = true
		}
	}
	byNode := make(map[NodeID]note.Verifier, len(keys))
	for id, v := range keys {
		byNode[NewNodeID(id)] = v
	}
	witnesses := make([]note.Verifier, 0, len(res.Selected))
	for _, node := range res.Selected {
		if !published[node] {
			return tlogiroh.Policy{}, fmt.Errorf("%w: %s was selected but did not publish", ErrMalformed, node[:8])
		}
		v, ok := byNode[node]
		if !ok {
			return tlogiroh.Policy{}, fmt.Errorf("%w: no witness key for %s", ErrMalformed, node[:8])
		}
		witnesses = append(witnesses, v)
	}
	policy, err := tlogiroh.NewPolicy(origin, operator, witnesses, k)
	if err != nil {
		return tlogiroh.Policy{}, fmt.Errorf("sortition witness policy: %w", err)
	}
	return policy, nil
}
