package sortitioniroh

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// A testBeacon is a deterministic roster of endpoint keys with one open epoch,
// shared by the offline tests.
type testBeacon struct {
	authority key.SecretKey
	members   []key.SecretKey
	roster    Roster
	epoch     EpochHeader
}

// testKey returns the deterministic endpoint key named name.
func testKey(name string) key.SecretKey {
	return key.NewSecretKey(sha256.Sum256([]byte("sortitioniroh-test/" + name)))
}

// newTestBeacon returns a beacon with n members, without running an authority.
func newTestBeacon(t *testing.T, n int) testBeacon {
	t.Helper()
	b := testBeacon{authority: testKey("authority")}
	var entries []RosterEntry
	for i := range n {
		sk := testKey(fmt.Sprintf("member-%d", i))
		b.members = append(b.members, sk)
		entry := RosterEntry{Version: Version1, NodeID: NewNodeID(sk.Public().EndpointID()), Weight: 1, Since: 1}
		entry.Signature = sign(b.authority, entry.SigningBytes())
		entries = append(entries, entry)
	}
	roster, err := NewRoster(b.authority.Public().EndpointID(), entries)
	if err != nil {
		t.Fatal(err)
	}
	b.roster = roster
	b.epoch = EpochHeader{
		Version:      Version1,
		Epoch:        1,
		RosterDigest: roster.Digest(),
		BeaconID:     "test-beacon",
		Suite:        SuiteECVRF,
		Deadline:     uint64(time.Now().UnixMicro()),
	}
	b.epoch.Signature = sign(b.authority, b.epoch.SigningBytes())
	return b
}

// output returns member i's signed output for the beacon's epoch.
func (b testBeacon) output(t *testing.T, i int) MemberOutput {
	t.Helper()
	return b.outputFrom(t, b.members[i])
}

// outputFrom returns sk's signed output for the beacon's epoch, whether or not
// sk is enrolled.
func (b testBeacon) outputFrom(t *testing.T, sk key.SecretKey) MemberOutput {
	t.Helper()
	ctx := b.epoch.Context()
	output, proof, err := Prove(sk, ctx)
	if err != nil {
		t.Fatal(err)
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
		PublishedAt:    1,
		Output:         output,
		Proof:          proof,
	}
	m.Signature = sign(sk, m.SigningBytes())
	return m
}

// resign restores a member output's signature after a field was changed.
func (b testBeacon) resign(i int, m MemberOutput) MemberOutput {
	m.Signature = sign(b.members[i], m.SigningBytes())
	return m
}

func (b testBeacon) node(i int) NodeID { return NewNodeID(b.members[i].Public().EndpointID()) }

func TestValidateMemberOutput(t *testing.T) {
	b := newTestBeacon(t, 4)
	valid := b.output(t, 0)
	other := newTestBeacon(t, 3)

	tests := []struct {
		name    string
		roster  Roster
		ctx     BeaconContext
		output  MemberOutput
		wantErr bool
	}{
		{name: "valid", roster: b.roster, ctx: b.epoch.Context(), output: valid},
		{
			name: "wrong roster", roster: other.roster, ctx: other.epoch.Context(),
			output: valid, wantErr: true,
		},
		{
			name: "wrong suite", roster: b.roster, ctx: b.epoch.Context(),
			output: b.resign(0, func() MemberOutput { m := valid; m.Suite = "ECVRF-P256-SHA256-TAI"; return m }()), wantErr: true,
		},
		{
			name: "wrong input digest", roster: b.roster, ctx: b.epoch.Context(),
			output: b.resign(0, func() MemberOutput { m := valid; m.InputDigest = Digest{1}; return m }()), wantErr: true,
		},
		{
			name: "bad proof", roster: b.roster, ctx: b.epoch.Context(),
			output: b.resign(0, func() MemberOutput {
				m := valid
				m.Proof = slices.Clone(m.Proof)
				m.Proof[0] ^= 1
				return m
			}()), wantErr: true,
		},
		{
			name: "output not from proof", roster: b.roster, ctx: b.epoch.Context(),
			output: b.resign(0, func() MemberOutput {
				m := valid
				m.Output = slices.Clone(m.Output)
				m.Output[0] ^= 1
				return m
			}()), wantErr: true,
		},
		{
			name: "bad signature", roster: b.roster, ctx: b.epoch.Context(),
			output: func() MemberOutput {
				m := valid
				m.Signature = slices.Clone(m.Signature)
				m.Signature[0] ^= 1
				return m
			}(), wantErr: true,
		},
		{
			name: "signed by another member", roster: b.roster, ctx: b.epoch.Context(),
			output: b.resign(1, valid), wantErr: true,
		},
		{
			name: "not a roster member", roster: b.roster, ctx: b.epoch.Context(),
			output: b.outputFrom(t, testKey("stranger")), wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateMemberOutput(tt.roster, tt.ctx, tt.output)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ValidateMemberOutput = %v, want error: %v", err, tt.wantErr)
			}
			if err != nil && !errors.Is(err, ErrMalformed) {
				t.Fatalf("error %v does not wrap ErrMalformed", err)
			}
		})
	}
}

func TestCollectorStatuses(t *testing.T) {
	b := newTestBeacon(t, 4)
	c := NewCollector(b.roster, b.epoch.Context())

	// Member 0 publishes; a repeat delivery of the same bytes is ignored.
	if err := c.Add(b.output(t, 0)); err != nil {
		t.Fatal(err)
	}
	if err := c.Add(b.output(t, 0)); err != nil {
		t.Fatalf("duplicate delivery: %v", err)
	}
	// Member 1 equivocates.
	if err := c.Add(b.output(t, 1)); err != nil {
		t.Fatal(err)
	}
	fork := b.output(t, 1)
	fork.PublishedAt = 2
	if err := c.Add(b.resign(1, fork)); err == nil {
		t.Fatal("accepted a conflicting second output")
	}
	// Member 2 publishes something that does not verify.
	bad := b.output(t, 2)
	bad.Proof = slices.Clone(bad.Proof)
	bad.Proof[0] ^= 1
	if err := c.Add(b.resign(2, bad)); err == nil {
		t.Fatal("accepted an output whose proof does not verify")
	}
	// Member 3 withholds.

	transcript, err := c.Finalize(b.members[0], b.epoch.Deadline, Digest{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[NodeID]MemberStatus{
		b.node(0): Published,
		b.node(1): Equivocated,
		b.node(2): Invalid,
		b.node(3): Withheld,
	}
	for _, m := range transcript.Members {
		if m.Status != want[m.NodeID] {
			t.Errorf("%s status = %q, want %q", m.NodeID[:8], m.Status, want[m.NodeID])
		}
	}
	if transcript.Version != Version2 || transcript.Anchor != (Digest{}) {
		t.Errorf("transcript version = %d with anchor %s, want an unanchored version 2", transcript.Version, transcript.Anchor)
	}
	if _, err := c.Finalize(b.members[0], b.epoch.Deadline, Digest{}); err == nil {
		t.Fatal("finalized a collector twice")
	}
}

func TestCollectorFinalizationIsDeterministic(t *testing.T) {
	b := newTestBeacon(t, 5)
	outputs := []MemberOutput{b.output(t, 0), b.output(t, 1), b.output(t, 2), b.output(t, 3)}

	finalize := func(order []int, anchor Digest) Transcript {
		t.Helper()
		c := NewCollector(b.roster, b.epoch.Context())
		for _, i := range order {
			if err := c.Add(outputs[i]); err != nil {
				t.Fatal(err)
			}
		}
		transcript, err := c.Finalize(b.members[0], b.epoch.Deadline, anchor)
		if err != nil {
			t.Fatal(err)
		}
		return transcript
	}
	first := finalize([]int{0, 1, 2, 3}, Digest{})
	second := finalize([]int{3, 1, 0, 2}, Digest{})
	if string(first.Canonical()) != string(second.Canonical()) {
		t.Fatal("delivery order changed the transcript")
	}
	if err := Verify(first, outputs, b.roster); err != nil {
		t.Fatal(err)
	}
	anchored := finalize([]int{0, 1, 2, 3}, Digest{0xa1})
	if anchored.Version != Version2 || anchored.Seed == first.Seed {
		t.Fatalf("anchored transcript version = %d, seed changed: %v", anchored.Version, anchored.Seed != first.Seed)
	}
	if err := Verify(anchored, outputs, b.roster); err != nil {
		t.Fatal(err)
	}
	// Two peers that saw the same outputs agree on the seed and the epoch
	// digest even though each signed its own transcript.
	c := NewCollector(b.roster, b.epoch.Context())
	for _, out := range outputs {
		if err := c.Add(out); err != nil {
			t.Fatal(err)
		}
	}
	other, err := c.Finalize(b.members[1], b.epoch.Deadline, Digest{})
	if err != nil {
		t.Fatal(err)
	}
	if other.Finalizer == first.Finalizer {
		t.Fatal("the two transcripts have the same finalizer")
	}
	if other.Seed != first.Seed || other.EpochDigest() != first.EpochDigest() {
		t.Fatal("the finalizer changed the seed or the epoch digest")
	}
	if other.Digest() == first.Digest() {
		t.Fatal("two differently signed transcripts have the same digest")
	}
}

func TestVerifyRejectsTamperedTranscript(t *testing.T) {
	b := newTestBeacon(t, 4)
	outputs := []MemberOutput{b.output(t, 0), b.output(t, 1), b.output(t, 2)}
	c := NewCollector(b.roster, b.epoch.Context())
	for _, out := range outputs {
		if err := c.Add(out); err != nil {
			t.Fatal(err)
		}
	}
	good, err := c.Finalize(b.members[0], b.epoch.Deadline, Digest{})
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name    string
		corrupt func(*Transcript)
	}{
		{"claims a withholder published", func(t *Transcript) { t.Members[3].Status = Published }},
		{"drops a member", func(t *Transcript) { t.Members = t.Members[:3] }},
		{"changes the seed", func(t *Transcript) { t.Seed[0] ^= 1 }},
		{"changes the result digest", func(t *Transcript) { t.ResultDigest[0] ^= 1 }},
		{"changes an output digest", func(t *Transcript) { t.Members[0].OutputDigest[0] ^= 1 }},
		{"forges the finalizer signature", func(t *Transcript) { t.Signature[0] ^= 1 }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tampered := good
			tampered.Members = slices.Clone(good.Members)
			tampered.Signature = slices.Clone(good.Signature)
			tt.corrupt(&tampered)
			if err := Verify(tampered, outputs, b.roster); err == nil {
				t.Fatal("Verify accepted a tampered transcript")
			}
		})
	}
	if err := Verify(good, outputs, b.roster); err != nil {
		t.Fatalf("Verify rejected the untampered transcript: %v", err)
	}
}

func TestRosterRejectsForgedEntry(t *testing.T) {
	b := newTestBeacon(t, 2)
	sk := testKey("intruder")
	entry := RosterEntry{Version: Version1, NodeID: NewNodeID(sk.Public().EndpointID()), Weight: 1, Since: 1}
	entry.Signature = sign(sk, entry.SigningBytes()) // self-signed, not by the authority
	entries := append(slices.Clone(rosterEntries(t, b)), entry)
	if _, err := NewRoster(b.authority.Public().EndpointID(), entries); err == nil {
		t.Fatal("roster accepted an entry the authority did not sign")
	}
}

// rosterEntries rebuilds the signed entries of a beacon's roster.
func rosterEntries(t *testing.T, b testBeacon) []RosterEntry {
	t.Helper()
	var out []RosterEntry
	for _, node := range b.roster.Members() {
		entry, ok := b.roster.Entry(node)
		if !ok {
			t.Fatalf("roster lost %s", node[:8])
		}
		out = append(out, entry)
	}
	return out
}
