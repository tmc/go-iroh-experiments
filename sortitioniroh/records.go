package sortitioniroh

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/tmc/go-iroh/key"
)

// ErrMalformed reports a record that is missing a required field, is not
// canonically encoded, or does not verify.
var ErrMalformed = errors.New("sortitioniroh: malformed record")

// A Digest is a SHA-256 digest. Every record digest is domain separated by a
// string naming the record and its version.
type Digest [sha256.Size]byte

// String returns the lowercase hex encoding of d.
func (d Digest) String() string { return fmt.Sprintf("%x", d[:]) }

// A NodeID names a beacon participant. It is the lowercase hex encoding of an
// iroh [key.EndpointID], which is also the node's VRF verification key and the
// key its records are signed with.
type NodeID string

// NewNodeID returns the NodeID naming id.
func NewNodeID(id key.EndpointID) NodeID { return NodeID(id.String()) }

// EndpointID parses n back into an endpoint id.
func (n NodeID) EndpointID() (key.EndpointID, error) {
	id, err := key.ParseEndpointID(string(n))
	if err != nil {
		return key.EndpointID{}, fmt.Errorf("%w: node id %q: %v", ErrMalformed, string(n), err)
	}
	return id, nil
}

// Mode names the beacon construction a transcript reports.
type Mode string

// ModeRosterVRF is the only mode this package implements: every roster member
// publishes a VRF output and the transcript collects them.
const ModeRosterVRF Mode = "roster-vrf"

// A MemberStatus is one roster member's outcome in one epoch.
type MemberStatus string

// Member statuses. Published members contributed a valid output; withheld
// members published nothing before the deadline; equivocated members published
// two different outputs; invalid members published one that did not verify.
const (
	Published   MemberStatus = "published"
	Withheld    MemberStatus = "withheld"
	Equivocated MemberStatus = "equivocated"
	Invalid     MemberStatus = "invalid"
)

// Record versions. Version 2 is this package's transcript: it adds the
// optional anchor and moves the finalizer out of the prefix the seed commits
// to. Version 1 is the reference implementation's layout, which this package
// reads and digests identically but does not produce.
const (
	Version1 = 1
	Version2 = 2
)

// availability is the fixed availability statement of a roster-VRF transcript:
// every roster member has a status, so member absence is auditable.
const availability = "availability-audited"

// A BeaconContext is the immutable context one epoch's outputs are bound to.
// Its digest is the VRF input, so a member cannot reuse an output across
// epochs, rosters, beacons, or suites.
type BeaconContext struct {
	Epoch        uint64
	RosterDigest Digest
	BeaconID     string
	Suite        string
}

// A MemberOutput is one member's signed VRF output for one epoch.
//
// BeaconKeyID names the VRF key and TransportKeyID the signing key. One iroh
// endpoint key serves as both, so both equal the member's NodeID.
type MemberOutput struct {
	Version                                      uint16
	Epoch                                        uint64
	RosterDigest                                 Digest
	BeaconID, Suite, BeaconKeyID, TransportKeyID string
	NodeID                                       NodeID
	InputDigest                                  Digest
	PublishedAt                                  uint64
	Output, Proof, Signature                     []byte
}

// A TranscriptMember is one roster member's status in a transcript.
type TranscriptMember struct {
	NodeID       NodeID
	Status       MemberStatus
	OutputDigest Digest
}

// A Transcript is the finalized record of one epoch: a status for every roster
// member, the digest of the collected outputs, and the seed derived from them.
//
// Anchor is a version-2 field. When it is set, the transcript commits to an
// external ordering point (the hash of a witnessed tlogiroh checkpoint) that a
// member cannot predict, so withholding an output can delay an epoch but not
// steer its seed. A version-1 transcript has no anchor and encodes exactly as
// the reference implementation does.
//
// Every peer finalizes its own transcript, so two peers that collected the
// same outputs differ only in Finalizer and Signature. A version-2 transcript
// keeps those out of the seed, so such peers agree on the seed, on
// [Transcript.EpochDigest], and therefore on every committee drawn from it.
type Transcript struct {
	Version            uint16
	Epoch              uint64
	RosterDigest       Digest
	BeaconID, Suite    string
	Finalizer          NodeID
	DeadlineID         uint64
	Mode               Mode
	Availability       string
	Members            []TranscriptMember
	ResultDigest, Seed Digest
	Anchor             Digest
	Signature          []byte
}

// A SelectionRequest names one committee draw against a finalized transcript.
// Purpose, CandidateSetDigest, Required, and Algorithm are what this package
// sets; the remaining fields are carried for encoding compatibility with the
// reference implementation and may be left zero.
type SelectionRequest struct {
	Version                                                                                        uint16
	TranscriptDigest, Seed                                                                         Digest
	SessionID, GenerationID                                                                        string
	Epoch                                                                                          uint64
	RosterDigest                                                                                   Digest
	Purpose                                                                                        string
	Subject                                                                                        NodeID
	UpdateSlot                                                                                     uint64
	ContributionRoot, TraceRoot, SchemaDigest, PolicyDigest, CalibrationDigest, CandidateSetDigest Digest
	CapacitySnapshotDigest                                                                         Digest
	StageID                                                                                        string
	Required                                                                                       uint32
	Algorithm                                                                                      string
}

// A SelectionResult is the committee drawn for one request.
type SelectionResult struct {
	Version                           uint16
	RequestDigest, CandidateSetDigest Digest
	Selected                          []NodeID
	Skipped                           []Skipped
}

// A Skipped records a candidate the draw passed over and why.
type Skipped struct {
	NodeID NodeID
	Reason string
}

// A RosterEntry enrolls one endpoint, signed by the roster authority.
// Weight is always 1 in version 1: one endpoint, one ticket. Attestation is
// opaque to this package; a deployment may carry a hardware attestation there.
type RosterEntry struct {
	Version     uint16
	NodeID      NodeID
	Weight      uint32
	Attestation []byte
	Since       uint64
	Signature   []byte
}

// An EpochHeader opens one epoch, signed by the roster authority. Deadline is
// the finalization time in Unix microseconds; every peer finalizes the same
// transcript because every peer reads the same deadline.
type EpochHeader struct {
	Version         uint16
	Epoch           uint64
	RosterDigest    Digest
	BeaconID, Suite string
	Deadline        uint64
	Anchor          Digest
	Signature       []byte
}

// A BeaconInfo describes a beacon. The authority writes it into its roster
// doc so that a reader holding only the doc ticket finds everything else: the
// endpoint key that signs roster records, the beacon name, and where the audit
// log lives. The doc is single writer, so the ticket's namespace is what
// vouches for this record.
type BeaconInfo struct {
	Version      uint16
	Authority    NodeID
	BeaconID     string
	LogNamespace [32]byte
	LogAuthor    [32]byte
	LogOrigin    string
	LogKey       string // the log operator's note verifier key
}

// Context returns the beacon context h's outputs are bound to.
func (h EpochHeader) Context() BeaconContext {
	return BeaconContext{Epoch: h.Epoch, RosterDigest: h.RosterDigest, BeaconID: h.BeaconID, Suite: h.Suite}
}

// Domain strings. The beacon, member, transcript, seed, and selection domains
// are the reference implementation's, unchanged, so records cross-verify. The
// roster and epoch domains are this package's own.
const (
	beaconContextDomain    = "mlx-go-ccl/sortition/beacon-context/v1"
	memberOutputDomain     = "mlx-go-ccl/sortition/member-output/v1"
	transcriptDomain       = "mlx-go-ccl/sortition/transcript/v1"
	beaconSeedDomain       = "mlx-go-ccl/beacon-seed/v1"
	rosterVRFResultDomain  = "mlx-go-ccl/sortition/roster-vrf-result/v1"
	selectionRequestDomain = "mlx-go-ccl/sortition/selection-request/v1"
	selectionResultDomain  = "mlx-go-ccl/sortition/selection-result/v1"
	candidateSetDomain     = "mlx-go-ccl/sortition/candidate-set/v1"
	selectDomain           = "mlx-go-ccl/verify-select/v1"
	ticketDomain           = "mlx-go-ccl/verify-select/ticket/v1"

	epochDigestDomain = "sortitioniroh/epoch-digest/v1"
	rosterDomain      = "sortitioniroh/roster/v1"
	beaconInfoDomain  = "sortitioniroh/beacon-info/v1"
	rosterEntryDomain = "sortitioniroh/roster-entry/v1"
	epochHeaderDomain = "sortitioniroh/epoch-header/v1"
)

// domain returns the domain-separated digest of parts.
func domain(domain string, parts ...[]byte) Digest {
	h := sha256.New()
	h.Write([]byte(domain))
	for _, p := range parts {
		h.Write(p)
	}
	var d Digest
	copy(d[:], h.Sum(nil))
	return d
}
