package sortitioniroh

import (
	"encoding/binary"
	"fmt"
)

// Canonical encodings are big-endian and length-prefixed: fixed-width integers
// are written in their own width, digests as their 32 raw bytes, and variable
// fields as a uint32 length followed by the bytes. Every record has exactly one
// encoding, so digests are stable across implementations.

const (
	maxRecordBytes = 1 << 20
	maxFieldBytes  = 1 << 16
)

type encoder struct{ b []byte }

func (e *encoder) u16(v uint16) {
	e.b = binary.BigEndian.AppendUint16(e.b, v)
}

func (e *encoder) u32(v uint32) {
	e.b = binary.BigEndian.AppendUint32(e.b, v)
}

func (e *encoder) u64(v uint64) {
	e.b = binary.BigEndian.AppendUint64(e.b, v)
}

func (e *encoder) digest(v Digest) { e.b = append(e.b, v[:]...) }

func (e *encoder) field(v []byte) {
	e.u32(uint32(len(v)))
	e.b = append(e.b, v...)
}

func (e *encoder) string(v string) { e.field([]byte(v)) }

type decoder struct {
	b   []byte
	off int
	err error
}

func (d *decoder) take(n int) []byte {
	if d.err != nil || n < 0 || n > len(d.b)-d.off {
		d.err = fmt.Errorf("%w: truncated canonical record", ErrMalformed)
		return nil
	}
	v := d.b[d.off : d.off+n]
	d.off += n
	return v
}

func (d *decoder) u16() uint16 {
	b := d.take(2)
	if len(b) != 2 {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (d *decoder) u32() uint32 {
	b := d.take(4)
	if len(b) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (d *decoder) u64() uint64 {
	b := d.take(8)
	if len(b) != 8 {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (d *decoder) digest() Digest {
	var v Digest
	copy(v[:], d.take(len(v)))
	return v
}

func (d *decoder) field() []byte {
	n := d.u32()
	if n > maxFieldBytes {
		d.err = fmt.Errorf("%w: field too large", ErrMalformed)
		return nil
	}
	return append([]byte(nil), d.take(int(n))...)
}

func (d *decoder) string() string { return string(d.field()) }

// count reads a length prefix bounded by maxFieldBytes.
func (d *decoder) count() int {
	n := d.u32()
	if n > maxFieldBytes {
		d.err = fmt.Errorf("%w: element count too large", ErrMalformed)
		return 0
	}
	return int(n)
}

func (d *decoder) done() error {
	if d.err != nil {
		return d.err
	}
	if d.off != len(d.b) {
		return fmt.Errorf("%w: trailing canonical bytes", ErrMalformed)
	}
	return nil
}

// Digest returns the VRF input for c.
func (c BeaconContext) Digest() Digest {
	e := encoder{}
	e.u64(c.Epoch)
	e.digest(c.RosterDigest)
	e.string(c.BeaconID)
	e.string(c.Suite)
	return domain(beaconContextDomain, e.b)
}

// SigningBytes returns the bytes m's signature covers: every field but the
// signature itself, including the VRF output and proof.
func (m MemberOutput) SigningBytes() []byte {
	e := encoder{}
	e.u16(m.Version)
	e.u64(m.Epoch)
	e.digest(m.RosterDigest)
	e.string(m.BeaconID)
	e.string(m.Suite)
	e.string(m.BeaconKeyID)
	e.string(m.TransportKeyID)
	e.string(string(m.NodeID))
	e.digest(m.InputDigest)
	e.u64(m.PublishedAt)
	e.field(m.Output)
	e.field(m.Proof)
	return e.b
}

// Canonical returns m's complete canonical encoding.
func (m MemberOutput) Canonical() []byte {
	e := encoder{b: m.SigningBytes()}
	e.field(m.Signature)
	return e.b
}

// Digest returns m's domain-separated digest.
func (m MemberOutput) Digest() Digest { return domain(memberOutputDomain, m.Canonical()) }

// ParseMemberOutput decodes one complete canonical member output.
func ParseMemberOutput(b []byte) (MemberOutput, error) {
	if len(b) > maxRecordBytes {
		return MemberOutput{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	m := MemberOutput{
		Version:        d.u16(),
		Epoch:          d.u64(),
		RosterDigest:   d.digest(),
		BeaconID:       d.string(),
		Suite:          d.string(),
		BeaconKeyID:    d.string(),
		TransportKeyID: d.string(),
		NodeID:         NodeID(d.string()),
		InputDigest:    d.digest(),
		PublishedAt:    d.u64(),
		Output:         d.field(),
		Proof:          d.field(),
		Signature:      d.field(),
	}
	if err := d.done(); err != nil {
		return MemberOutput{}, err
	}
	return m, m.validate()
}

func (m MemberOutput) validate() error {
	if m.Version != Version1 || m.Epoch == 0 || m.NodeID == "" || m.BeaconID == "" || m.Suite == "" ||
		m.BeaconKeyID == "" || m.TransportKeyID == "" || len(m.Output) == 0 || len(m.Proof) == 0 || len(m.Signature) == 0 {
		return fmt.Errorf("%w: member output required field", ErrMalformed)
	}
	return nil
}

// CanonicalWithoutSeed returns t's encoding up to but excluding the seed. The
// seed is derived from it, so it cannot commit to itself.
//
// A version-2 transcript leaves the finalizer out of this prefix and carries
// it after the seed instead. Every peer finalizes its own transcript, so a
// seed that committed to the finalizer would differ from peer to peer and each
// would draw a different committee. Version 1 keeps the reference layout.
func (t Transcript) CanonicalWithoutSeed() []byte {
	e := encoder{}
	e.u16(t.Version)
	e.u64(t.Epoch)
	e.digest(t.RosterDigest)
	e.string(t.BeaconID)
	e.string(t.Suite)
	if t.Version == Version1 {
		e.string(string(t.Finalizer))
	}
	e.u64(t.DeadlineID)
	e.string(string(t.Mode))
	e.string(t.Availability)
	e.u32(uint32(len(t.Members)))
	for _, m := range t.Members {
		e.string(string(m.NodeID))
		e.string(string(m.Status))
		e.digest(m.OutputDigest)
	}
	e.digest(t.ResultDigest)
	if t.Version >= Version2 {
		e.digest(t.Anchor)
	}
	return e.b
}

// SigningBytes returns the bytes the finalizer's signature covers.
func (t Transcript) SigningBytes() []byte {
	e := encoder{b: t.CanonicalWithoutSeed()}
	e.digest(t.Seed)
	if t.Version >= Version2 {
		e.string(string(t.Finalizer))
	}
	return e.b
}

// EpochDigest identifies the epoch a transcript reports, without the finalizer
// or its signature. Peers announce it and compare: one digest across the
// beacon means every peer collected the same outputs, and more than one means
// a partition. A version-1 transcript commits to its finalizer, so its epoch
// digest is per finalizer.
func (t Transcript) EpochDigest() Digest {
	e := encoder{b: t.CanonicalWithoutSeed()}
	e.digest(t.Seed)
	return domain(epochDigestDomain, e.b)
}

// BindingDigest is what a selection request binds to. A version-1 transcript
// binds its full digest, as the reference implementation does. A version-2
// transcript binds its epoch digest, so peers that each signed their own
// transcript derive the same request and draw the same committee.
func (t Transcript) BindingDigest() Digest {
	if t.Version >= Version2 {
		return t.EpochDigest()
	}
	return t.Digest()
}

// Canonical returns t's complete canonical encoding.
func (t Transcript) Canonical() []byte {
	e := encoder{b: t.SigningBytes()}
	e.field(t.Signature)
	return e.b
}

// Digest returns t's domain-separated digest.
func (t Transcript) Digest() Digest { return domain(transcriptDomain, t.Canonical()) }

// Seed derives an epoch's seed from the digest of its collected outputs and
// the transcript they were collected into. A version-2 transcript commits to
// its anchor before the seed is taken, so the anchor is mixed into the seed.
func Seed(result Digest, t Transcript) Digest {
	withoutSeed := domain(transcriptDomain, t.CanonicalWithoutSeed())
	return domain(beaconSeedDomain, result[:], withoutSeed[:])
}

// ParseTranscript decodes one complete canonical transcript.
func ParseTranscript(b []byte) (Transcript, error) {
	if len(b) > maxRecordBytes {
		return Transcript{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	t := Transcript{
		Version:      d.u16(),
		Epoch:        d.u64(),
		RosterDigest: d.digest(),
		BeaconID:     d.string(),
		Suite:        d.string(),
	}
	if t.Version == Version1 {
		t.Finalizer = NodeID(d.string())
	}
	t.DeadlineID = d.u64()
	t.Mode = Mode(d.string())
	t.Availability = d.string()
	n := d.count()
	if d.err != nil {
		return Transcript{}, d.err
	}
	t.Members = make([]TranscriptMember, n)
	for i := range t.Members {
		t.Members[i] = TranscriptMember{NodeID: NodeID(d.string()), Status: MemberStatus(d.string()), OutputDigest: d.digest()}
	}
	t.ResultDigest = d.digest()
	if t.Version >= Version2 {
		t.Anchor = d.digest()
	}
	t.Seed = d.digest()
	if t.Version >= Version2 {
		t.Finalizer = NodeID(d.string())
	}
	t.Signature = d.field()
	if err := d.done(); err != nil {
		return Transcript{}, err
	}
	return t, t.validate()
}

func (t Transcript) validate() error {
	if t.Version != Version1 && t.Version != Version2 {
		return fmt.Errorf("%w: transcript version", ErrMalformed)
	}
	if t.Epoch == 0 || t.BeaconID == "" || t.Suite == "" || t.Finalizer == "" || t.DeadlineID == 0 || len(t.Signature) == 0 {
		return fmt.Errorf("%w: transcript required field", ErrMalformed)
	}
	if t.Mode != ModeRosterVRF {
		return fmt.Errorf("%w: transcript mode %q", ErrMalformed, string(t.Mode))
	}
	if t.Version == Version1 && t.Anchor != (Digest{}) {
		return fmt.Errorf("%w: anchor requires transcript version 2", ErrMalformed)
	}
	for i, m := range t.Members {
		if m.NodeID == "" || i > 0 && t.Members[i-1].NodeID >= m.NodeID {
			return fmt.Errorf("%w: transcript member order", ErrMalformed)
		}
		switch m.Status {
		case Published, Withheld, Equivocated, Invalid:
		default:
			return fmt.Errorf("%w: member status %q", ErrMalformed, string(m.Status))
		}
	}
	return nil
}

// Canonical returns r's complete canonical encoding.
func (r SelectionRequest) Canonical() []byte {
	e := encoder{}
	e.u16(r.Version)
	e.digest(r.TranscriptDigest)
	e.digest(r.Seed)
	e.string(r.SessionID)
	e.string(r.GenerationID)
	e.u64(r.Epoch)
	e.digest(r.RosterDigest)
	e.string(r.Purpose)
	e.string(string(r.Subject))
	e.u64(r.UpdateSlot)
	e.digest(r.ContributionRoot)
	e.digest(r.TraceRoot)
	e.digest(r.SchemaDigest)
	e.digest(r.PolicyDigest)
	e.digest(r.CalibrationDigest)
	e.digest(r.CandidateSetDigest)
	e.digest(r.CapacitySnapshotDigest)
	e.string(r.StageID)
	e.u32(r.Required)
	e.string(r.Algorithm)
	return e.b
}

// Digest returns r's domain-separated digest. It is what a selection result
// binds to, so no field of the request can be restated after the draw.
func (r SelectionRequest) Digest() Digest { return domain(selectionRequestDomain, r.Canonical()) }

// ParseSelectionRequest decodes one complete canonical selection request.
func ParseSelectionRequest(b []byte) (SelectionRequest, error) {
	if len(b) > maxRecordBytes {
		return SelectionRequest{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	r := SelectionRequest{
		Version:                d.u16(),
		TranscriptDigest:       d.digest(),
		Seed:                   d.digest(),
		SessionID:              d.string(),
		GenerationID:           d.string(),
		Epoch:                  d.u64(),
		RosterDigest:           d.digest(),
		Purpose:                d.string(),
		Subject:                NodeID(d.string()),
		UpdateSlot:             d.u64(),
		ContributionRoot:       d.digest(),
		TraceRoot:              d.digest(),
		SchemaDigest:           d.digest(),
		PolicyDigest:           d.digest(),
		CalibrationDigest:      d.digest(),
		CandidateSetDigest:     d.digest(),
		CapacitySnapshotDigest: d.digest(),
		StageID:                d.string(),
		Required:               d.u32(),
		Algorithm:              d.string(),
	}
	if err := d.done(); err != nil {
		return SelectionRequest{}, err
	}
	return r, r.validate()
}

func (r SelectionRequest) validate() error {
	if r.Version != Version1 || r.Epoch == 0 || r.Purpose == "" || r.Required == 0 || r.Algorithm == "" {
		return fmt.Errorf("%w: selection request required field", ErrMalformed)
	}
	return nil
}

// Canonical returns r's complete canonical encoding.
func (r SelectionResult) Canonical() []byte {
	e := encoder{}
	e.u16(r.Version)
	e.digest(r.RequestDigest)
	e.digest(r.CandidateSetDigest)
	e.u32(uint32(len(r.Selected)))
	for _, id := range r.Selected {
		e.string(string(id))
	}
	e.u32(uint32(len(r.Skipped)))
	for _, s := range r.Skipped {
		e.string(string(s.NodeID))
		e.string(s.Reason)
	}
	return e.b
}

// Digest returns r's domain-separated digest.
func (r SelectionResult) Digest() Digest { return domain(selectionResultDomain, r.Canonical()) }

// ParseSelectionResult decodes one complete canonical selection result.
func ParseSelectionResult(b []byte) (SelectionResult, error) {
	if len(b) > maxRecordBytes {
		return SelectionResult{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	r := SelectionResult{Version: d.u16(), RequestDigest: d.digest(), CandidateSetDigest: d.digest()}
	n := d.count()
	if d.err != nil {
		return SelectionResult{}, d.err
	}
	r.Selected = make([]NodeID, n)
	for i := range r.Selected {
		r.Selected[i] = NodeID(d.string())
	}
	n = d.count()
	if d.err != nil {
		return SelectionResult{}, d.err
	}
	r.Skipped = make([]Skipped, n)
	for i := range r.Skipped {
		r.Skipped[i] = Skipped{NodeID: NodeID(d.string()), Reason: d.string()}
	}
	if err := d.done(); err != nil {
		return SelectionResult{}, err
	}
	if r.Version != Version1 {
		return SelectionResult{}, fmt.Errorf("%w: selection result version", ErrMalformed)
	}
	return r, nil
}

// SigningBytes returns the bytes the roster authority's signature covers.
func (r RosterEntry) SigningBytes() []byte {
	e := encoder{}
	e.u16(r.Version)
	e.string(string(r.NodeID))
	e.u32(r.Weight)
	e.field(r.Attestation)
	e.u64(r.Since)
	return e.b
}

// Canonical returns r's complete canonical encoding.
func (r RosterEntry) Canonical() []byte {
	e := encoder{b: r.SigningBytes()}
	e.field(r.Signature)
	return e.b
}

// Digest returns r's domain-separated digest.
func (r RosterEntry) Digest() Digest { return domain(rosterEntryDomain, r.Canonical()) }

// ParseRosterEntry decodes one complete canonical roster entry.
func ParseRosterEntry(b []byte) (RosterEntry, error) {
	if len(b) > maxRecordBytes {
		return RosterEntry{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	r := RosterEntry{
		Version:     d.u16(),
		NodeID:      NodeID(d.string()),
		Weight:      d.u32(),
		Attestation: d.field(),
		Since:       d.u64(),
		Signature:   d.field(),
	}
	if err := d.done(); err != nil {
		return RosterEntry{}, err
	}
	if r.Version != Version1 || r.NodeID == "" || r.Weight != 1 || len(r.Signature) == 0 {
		return RosterEntry{}, fmt.Errorf("%w: roster entry required field", ErrMalformed)
	}
	return r, nil
}

// SigningBytes returns the bytes the roster authority's signature covers.
func (h EpochHeader) SigningBytes() []byte {
	e := encoder{}
	e.u16(h.Version)
	e.u64(h.Epoch)
	e.digest(h.RosterDigest)
	e.string(h.BeaconID)
	e.string(h.Suite)
	e.u64(h.Deadline)
	e.digest(h.Anchor)
	return e.b
}

// Canonical returns h's complete canonical encoding.
func (h EpochHeader) Canonical() []byte {
	e := encoder{b: h.SigningBytes()}
	e.field(h.Signature)
	return e.b
}

// Digest returns h's domain-separated digest.
func (h EpochHeader) Digest() Digest { return domain(epochHeaderDomain, h.Canonical()) }

// ParseEpochHeader decodes one complete canonical epoch header.
func ParseEpochHeader(b []byte) (EpochHeader, error) {
	if len(b) > maxRecordBytes {
		return EpochHeader{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	h := EpochHeader{
		Version:      d.u16(),
		Epoch:        d.u64(),
		RosterDigest: d.digest(),
		BeaconID:     d.string(),
		Suite:        d.string(),
		Deadline:     d.u64(),
		Anchor:       d.digest(),
		Signature:    d.field(),
	}
	if err := d.done(); err != nil {
		return EpochHeader{}, err
	}
	if h.Version != Version1 || h.Epoch == 0 || h.BeaconID == "" || h.Suite == "" || h.Deadline == 0 || len(h.Signature) == 0 {
		return EpochHeader{}, fmt.Errorf("%w: epoch header required field", ErrMalformed)
	}
	return h, nil
}

// Canonical returns i's complete canonical encoding.
func (i BeaconInfo) Canonical() []byte {
	e := encoder{}
	e.u16(i.Version)
	e.string(string(i.Authority))
	e.string(i.BeaconID)
	e.field(i.LogNamespace[:])
	e.field(i.LogAuthor[:])
	e.string(i.LogOrigin)
	e.string(i.LogKey)
	return e.b
}

// Digest returns i's domain-separated digest.
func (i BeaconInfo) Digest() Digest { return domain(beaconInfoDomain, i.Canonical()) }

// ParseBeaconInfo decodes one complete canonical beacon description.
func ParseBeaconInfo(b []byte) (BeaconInfo, error) {
	if len(b) > maxRecordBytes {
		return BeaconInfo{}, fmt.Errorf("%w: record too large", ErrMalformed)
	}
	d := decoder{b: b}
	i := BeaconInfo{Version: d.u16(), Authority: NodeID(d.string()), BeaconID: d.string()}
	namespace, author := d.field(), d.field()
	i.LogOrigin = d.string()
	i.LogKey = d.string()
	if err := d.done(); err != nil {
		return BeaconInfo{}, err
	}
	if i.Version != Version1 || i.Authority == "" || i.BeaconID == "" || i.LogOrigin == "" || i.LogKey == "" ||
		len(namespace) != len(i.LogNamespace) || len(author) != len(i.LogAuthor) {
		return BeaconInfo{}, fmt.Errorf("%w: beacon info required field", ErrMalformed)
	}
	copy(i.LogNamespace[:], namespace)
	copy(i.LogAuthor[:], author)
	return i, nil
}
