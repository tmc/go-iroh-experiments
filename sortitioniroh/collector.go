package sortitioniroh

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tmc/go-iroh/key"
)

// ValidateMemberOutput checks one member output against a roster and a beacon
// context: roster membership, the context it names, its input digest, the VRF
// proof under the member's endpoint key, and the outer signature.
func ValidateMemberOutput(roster Roster, ctx BeaconContext, m MemberOutput) error {
	if err := m.validate(); err != nil {
		return err
	}
	if ctx.RosterDigest != roster.Digest() {
		return fmt.Errorf("%w: beacon context names another roster", ErrMalformed)
	}
	if !roster.Contains(m.NodeID) {
		return fmt.Errorf("%w: %s is not a roster member", ErrMalformed, m.NodeID[:8])
	}
	if m.Epoch != ctx.Epoch || m.RosterDigest != ctx.RosterDigest || m.BeaconID != ctx.BeaconID || m.Suite != ctx.Suite {
		return fmt.Errorf("%w: member output context", ErrMalformed)
	}
	if m.BeaconKeyID != string(m.NodeID) || m.TransportKeyID != string(m.NodeID) {
		return fmt.Errorf("%w: member output key ids must name the endpoint", ErrMalformed)
	}
	if m.InputDigest != ctx.Digest() {
		return fmt.Errorf("%w: member output input digest", ErrMalformed)
	}
	if err := verifyOutput(m.NodeID, ctx, m.Output, m.Proof); err != nil {
		return err
	}
	return verify(m.NodeID, m.SigningBytes(), m.Signature)
}

// NewMemberOutput returns sk's signed VRF output for one epoch. The proof is
// over the epoch's beacon context, so the output can be neither replayed into
// another epoch nor produced by anyone but the holder of sk.
func NewMemberOutput(sk key.SecretKey, h EpochHeader) (MemberOutput, error) {
	ctx := h.Context()
	output, proof, err := Prove(sk, ctx)
	if err != nil {
		return MemberOutput{}, err
	}
	node := NewNodeID(sk.Public().EndpointID())
	m := MemberOutput{
		Version:        Version1,
		Epoch:          ctx.Epoch,
		RosterDigest:   ctx.RosterDigest,
		BeaconID:       ctx.BeaconID,
		Suite:          ctx.Suite,
		BeaconKeyID:    string(node),
		TransportKeyID: string(node),
		NodeID:         node,
		InputDigest:    ctx.Digest(),
		PublishedAt:    uint64(time.Now().UnixMicro()),
		Output:         output,
		Proof:          proof,
	}
	m.Signature = sign(sk, m.SigningBytes())
	return m, nil
}

// A Collector gathers one epoch's member outputs and finalizes them into a
// transcript. It keeps every delivery as evidence, including invalid and
// conflicting ones, and never reopens a finalized epoch. A Collector is not
// safe for concurrent use.
//
// Finalization is deterministic: two collectors fed the same set of outputs in
// any order produce byte-identical transcripts.
type Collector struct {
	roster    Roster
	ctx       BeaconContext
	outputs   map[NodeID]MemberOutput
	evidence  []MemberOutput
	status    map[NodeID]MemberStatus
	finalized bool
}

// NewCollector returns a collector for one epoch of roster under ctx.
func NewCollector(roster Roster, ctx BeaconContext) *Collector {
	return &Collector{
		roster:  roster,
		ctx:     ctx,
		outputs: make(map[NodeID]MemberOutput),
		status:  make(map[NodeID]MemberStatus),
	}
}

// Add records one delivered output. An exact duplicate is ignored. A second,
// differing output from the same member makes that member equivocated for the
// rest of the epoch; an output that does not validate makes it invalid. Both
// cases return an error describing the delivery while recording the status.
func (c *Collector) Add(m MemberOutput) error {
	if c.finalized {
		return fmt.Errorf("%w: collector finalized", ErrMalformed)
	}
	if !c.roster.Contains(m.NodeID) {
		return fmt.Errorf("%w: %s is not a roster member", ErrMalformed, m.NodeID[:8])
	}
	if old, ok := c.outputs[m.NodeID]; ok {
		if bytes.Equal(old.Canonical(), m.Canonical()) {
			return nil
		}
		c.evidence = append(c.evidence, m)
		c.status[m.NodeID] = Equivocated
		return fmt.Errorf("%w: conflicting output from %s", ErrMalformed, m.NodeID[:8])
	}
	c.outputs[m.NodeID] = m
	c.evidence = append(c.evidence, m)
	if err := ValidateMemberOutput(c.roster, c.ctx, m); err != nil {
		c.status[m.NodeID] = Invalid
		return err
	}
	c.status[m.NodeID] = Published
	return nil
}

// Evidence returns every delivery the collector kept, including the invalid
// and conflicting ones. It is what [Verify] and [Audit] recheck a transcript
// against.
func (c *Collector) Evidence() []MemberOutput { return slices.Clone(c.evidence) }

// Finalize closes the epoch at deadline and returns the signed transcript.
// Every roster member gets a status; members that delivered nothing are
// withheld. A non-zero anchor makes a version-2 transcript whose seed is mixed
// with the anchor, so withholding an output cannot steer the seed.
//
// finalizer must be the secret key of a roster member.
func (c *Collector) Finalize(finalizer key.SecretKey, deadlineID uint64, anchor Digest) (Transcript, error) {
	if c.finalized {
		return Transcript{}, fmt.Errorf("%w: collector finalized", ErrMalformed)
	}
	if finalizer.IsZero() || deadlineID == 0 {
		return Transcript{}, fmt.Errorf("%w: finalizer state", ErrMalformed)
	}
	node := NewNodeID(finalizer.Public().EndpointID())
	if !c.roster.Contains(node) {
		return Transcript{}, fmt.Errorf("%w: finalizer %s is not a roster member", ErrMalformed, node[:8])
	}
	members := make([]TranscriptMember, 0, c.roster.Len())
	valid := make([]MemberOutput, 0, len(c.outputs))
	for _, id := range c.roster.Members() {
		status := c.status[id]
		if status == "" {
			status = Withheld
		}
		m := TranscriptMember{NodeID: id, Status: status}
		if status == Published {
			out := c.outputs[id]
			m.OutputDigest = out.Digest()
			valid = append(valid, out)
		}
		members = append(members, m)
	}
	t := Transcript{
		Version:      Version2,
		Epoch:        c.ctx.Epoch,
		RosterDigest: c.ctx.RosterDigest,
		BeaconID:     c.ctx.BeaconID,
		Suite:        c.ctx.Suite,
		Finalizer:    node,
		DeadlineID:   deadlineID,
		Mode:         ModeRosterVRF,
		Availability: availability,
		Members:      members,
		ResultDigest: resultDigest(valid),
		Anchor:       anchor,
	}
	t.Seed = Seed(t.ResultDigest, t)
	t.Signature = sign(finalizer, t.SigningBytes())
	if err := Verify(t, c.evidence, c.roster); err != nil {
		return Transcript{}, err
	}
	c.finalized = true
	return t, nil
}

// resultDigest commits to the digests of the outputs that were published, in
// canonical node order.
func resultDigest(outputs []MemberOutput) Digest {
	sorted := slices.Clone(outputs)
	slices.SortFunc(sorted, func(a, b MemberOutput) int { return strings.Compare(string(a.NodeID), string(b.NodeID)) })
	e := encoder{}
	for _, out := range sorted {
		e.digest(out.Digest())
	}
	return domain(rosterVRFResultDomain, e.b)
}

// Verify rechecks a finalized transcript offline against the outputs it was
// built from: every roster member has the right status, every published output
// validates and matches its recorded digest, the result digest and seed follow
// from them, and the finalizer signed the whole.
func Verify(t Transcript, outputs []MemberOutput, roster Roster) error {
	if err := t.validate(); err != nil {
		return err
	}
	if t.RosterDigest != roster.Digest() {
		return fmt.Errorf("%w: transcript names another roster", ErrMalformed)
	}
	if t.Availability != availability {
		return fmt.Errorf("%w: transcript availability %q", ErrMalformed, t.Availability)
	}
	if !roster.Contains(t.Finalizer) {
		return fmt.Errorf("%w: finalizer %s is not a roster member", ErrMalformed, t.Finalizer[:8])
	}
	ctx := BeaconContext{Epoch: t.Epoch, RosterDigest: t.RosterDigest, BeaconID: t.BeaconID, Suite: t.Suite}
	expected := roster.Members()
	if len(expected) != len(t.Members) {
		return fmt.Errorf("%w: transcript has %d members, roster has %d", ErrMalformed, len(t.Members), len(expected))
	}
	first := make(map[NodeID]MemberOutput, len(outputs))
	equivocated := make(map[NodeID]bool)
	for _, out := range outputs {
		if !roster.Contains(out.NodeID) {
			return fmt.Errorf("%w: output from non-member %s", ErrMalformed, out.NodeID[:8])
		}
		if previous, ok := first[out.NodeID]; ok {
			if !bytes.Equal(previous.Canonical(), out.Canonical()) {
				equivocated[out.NodeID] = true
			}
			continue
		}
		first[out.NodeID] = out
	}
	var valid []MemberOutput
	for i, member := range t.Members {
		if member.NodeID != expected[i] {
			return fmt.Errorf("%w: transcript member order", ErrMalformed)
		}
		out, published := first[member.NodeID]
		switch member.Status {
		case Published:
			if !published || equivocated[member.NodeID] {
				return fmt.Errorf("%w: %s is published without a single valid output", ErrMalformed, member.NodeID[:8])
			}
			if err := ValidateMemberOutput(roster, ctx, out); err != nil {
				return err
			}
			if member.OutputDigest != out.Digest() {
				return fmt.Errorf("%w: output digest for %s", ErrMalformed, member.NodeID[:8])
			}
			valid = append(valid, out)
		case Withheld:
			if published {
				return fmt.Errorf("%w: %s is withheld but published", ErrMalformed, member.NodeID[:8])
			}
		case Equivocated:
			if !equivocated[member.NodeID] {
				return fmt.Errorf("%w: no equivocation evidence for %s", ErrMalformed, member.NodeID[:8])
			}
		case Invalid:
			if !published {
				return fmt.Errorf("%w: no invalid-output evidence for %s", ErrMalformed, member.NodeID[:8])
			}
		}
	}
	if t.ResultDigest != resultDigest(valid) {
		return fmt.Errorf("%w: transcript result digest", ErrMalformed)
	}
	if t.Seed != Seed(t.ResultDigest, t) {
		return fmt.Errorf("%w: transcript seed", ErrMalformed)
	}
	return verify(t.Finalizer, t.SigningBytes(), t.Signature)
}
