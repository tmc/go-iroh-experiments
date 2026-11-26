package sortitioniroh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"testing"
)

// The vectors in testdata/v1.txtar were produced by the reference
// implementation, mlx-go-ccl/mgccl/sortition. Reproducing their digests here is
// the cross-implementation compatibility claim: the two implementations agree
// on canonical encodings, domain strings, and seed derivation, so a transcript
// produced by either verifies in the other.
//
// The reference fixture identifies members by name and holds their keys in an
// attest roster, so the code below rebuilds that roster's digest and key ids
// from mgccl/attest's canonical encodings, and its deterministic FakeSuite
// outputs. None of it is part of the package: sortitioniroh identifies members
// by endpoint id and proves with a real VRF.

// fixtureNodes are the reference fixture's members, in roster order.
var fixtureNodes = []NodeID{"a", "b", "c", "d"}

const (
	fixtureEpoch    = 7
	fixtureBeaconID = "beacon-7"
	fixtureSuite    = "ed25519"
	fixtureDeadline = 9
)

// attestCredential mirrors mgccl/attest.Credential for the two purposes the
// fixture uses.
type attestCredential struct {
	purpose   string
	publicKey []byte
	nodeID    string
	epoch     uint64
}

// canonical mirrors attest.Credential.Canonical.
func (c attestCredential) canonical() []byte {
	e := encoder{}
	e.u16(1)
	e.string(c.purpose)
	e.string(fixtureSuite)
	e.field(c.publicKey)
	e.string(c.nodeID)
	e.u64(c.epoch)
	e.u64(c.epoch)
	e.digest(Digest{})
	e.digest(Digest{})
	return e.b
}

// keyID mirrors attest.Credential.KeyID: the first 16 bytes of the credential
// digest, in lowercase hex.
func (c attestCredential) keyID() string {
	d := domain("mlx-go-ccl/roster-credential/v1", c.canonical())
	return hex.EncodeToString(d[:16])
}

// fixture is the reference fixture: four members with one beacon and one
// transport credential each, in one attest roster at epoch 7.
type fixture struct {
	private      map[NodeID]ed25519.PrivateKey
	credentials  map[NodeID]map[string]attestCredential
	rosterDigest Digest
}

func newFixture() fixture {
	f := fixture{
		private:     make(map[NodeID]ed25519.PrivateKey),
		credentials: make(map[NodeID]map[string]attestCredential),
	}
	var all []attestCredential
	for _, node := range fixtureNodes {
		seed := sha256.Sum256([]byte("sortition-test-" + string(node)))
		private := ed25519.NewKeyFromSeed(seed[:])
		f.private[node] = private
		f.credentials[node] = make(map[string]attestCredential)
		for _, purpose := range []string{"beacon", "transport"} {
			c := attestCredential{purpose: purpose, publicKey: private.Public().(ed25519.PublicKey), nodeID: string(node), epoch: fixtureEpoch}
			f.credentials[node][purpose] = c
			all = append(all, c)
		}
	}
	// attest.NewRoster orders credentials by node id, then purpose, then key id.
	slices.SortFunc(all, func(x, y attestCredential) int {
		if c := strings.Compare(x.nodeID, y.nodeID); c != 0 {
			return c
		}
		if c := strings.Compare(x.purpose, y.purpose); c != 0 {
			return c
		}
		return strings.Compare(x.keyID(), y.keyID())
	})
	// attest.Roster.Canonical, with no reducer configuration.
	e := encoder{}
	e.u16(1)
	e.u64(fixtureEpoch)
	e.u32(uint32(len(all)))
	for _, c := range all {
		e.field(c.canonical())
	}
	e.field(nil)
	e.digest(Digest{})
	e.u32(0)
	f.rosterDigest = domain("mlx-go-ccl/attest/roster/v1", e.b)
	return f
}

func (f fixture) context() BeaconContext {
	return BeaconContext{Epoch: fixtureEpoch, RosterDigest: f.rosterDigest, BeaconID: fixtureBeaconID, Suite: fixtureSuite}
}

// fakeOutput mirrors mgccl/sortition.FakeOutput, the reference fixture's
// deterministic stand-in for a VRF. It is not a VRF and provides no
// unpredictability; it exists here only to rebuild the recorded vectors.
func fakeOutput(publicKey []byte, input Digest) (output, proof []byte) {
	h := sha256.New()
	h.Write([]byte("mlx-go-ccl/sortition/fake-output/v1"))
	h.Write(publicKey)
	h.Write(input[:])
	output = h.Sum(nil)
	h.Reset()
	h.Write([]byte("mlx-go-ccl/sortition/fake-proof/v1"))
	h.Write(publicKey)
	h.Write(input[:])
	h.Write(output)
	return output, h.Sum(nil)
}

func (f fixture) output(node NodeID) MemberOutput {
	ctx := f.context()
	beacon := f.credentials[node]["beacon"]
	output, proof := fakeOutput(beacon.publicKey, ctx.Digest())
	m := MemberOutput{
		Version:        Version1,
		Epoch:          ctx.Epoch,
		RosterDigest:   ctx.RosterDigest,
		BeaconID:       ctx.BeaconID,
		Suite:          ctx.Suite,
		BeaconKeyID:    beacon.keyID(),
		TransportKeyID: f.credentials[node]["transport"].keyID(),
		NodeID:         node,
		InputDigest:    ctx.Digest(),
		PublishedAt:    1,
		Output:         output,
		Proof:          proof,
	}
	m.Signature = ed25519.Sign(f.private[node], m.SigningBytes())
	return m
}

// transcript rebuilds the fixture transcript: a, b, and c published, d
// withheld, finalized by a.
func (f fixture) transcript() Transcript {
	var members []TranscriptMember
	var valid []MemberOutput
	for _, node := range fixtureNodes {
		m := TranscriptMember{NodeID: node, Status: Withheld}
		if node != "d" {
			out := f.output(node)
			m.Status, m.OutputDigest = Published, out.Digest()
			valid = append(valid, out)
		}
		members = append(members, m)
	}
	t := Transcript{
		Version:      Version1,
		Epoch:        fixtureEpoch,
		RosterDigest: f.rosterDigest,
		BeaconID:     fixtureBeaconID,
		Suite:        fixtureSuite,
		Finalizer:    "a",
		DeadlineID:   fixtureDeadline,
		Mode:         ModeRosterVRF,
		Availability: availability,
		Members:      members,
		ResultDigest: resultDigest(valid),
	}
	t.Seed = Seed(t.ResultDigest, t)
	t.Signature = ed25519.Sign(f.private["a"], t.SigningBytes())
	return t
}

// vectors returns the sections of testdata/v1.txtar.
func vectors(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("testdata/v1.txtar")
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string)
	name := ""
	for line := range strings.Lines(string(data)) {
		if after, ok := strings.CutPrefix(strings.TrimSpace(line), "-- "); ok {
			name, _, _ = strings.Cut(after, " --")
			continue
		}
		if name != "" {
			out[name] += strings.TrimSpace(line)
		}
	}
	if len(out) == 0 {
		t.Fatal("no vectors in testdata/v1.txtar")
	}
	return out
}

// TestVectorTranscriptDigest reproduces the recorded transcript digest from
// the reference fixture, which is the compatibility claim.
func TestVectorTranscriptDigest(t *testing.T) {
	want := vectors(t)["transcript.digest"]
	if got := newFixture().transcript().Digest().String(); got != want {
		t.Fatalf("transcript digest = %s, want %s", got, want)
	}
}

// TestVectorRoundTrip checks that every record of the fixture survives
// encoding and decoding with its digest intact.
func TestVectorRoundTrip(t *testing.T) {
	f := newFixture()
	transcript := f.transcript()
	request := SelectionRequest{
		Version:            Version1,
		TranscriptDigest:   transcript.Digest(),
		Seed:               transcript.Seed,
		SessionID:          "s",
		GenerationID:       "g",
		Epoch:              fixtureEpoch,
		RosterDigest:       f.rosterDigest,
		Purpose:            "witness",
		Subject:            "a",
		UpdateSlot:         3,
		StageID:            "worker",
		CandidateSetDigest: Digest{1},
		Required:           2,
		Algorithm:          "v1",
	}
	result := SelectionResult{
		Version:            Version1,
		RequestDigest:      request.Digest(),
		CandidateSetDigest: request.CandidateSetDigest,
		Selected:           []NodeID{"b", "c"},
		Skipped:            []Skipped{{NodeID: "d", Reason: "withheld"}},
	}
	entry := RosterEntry{Version: Version1, NodeID: "a", Weight: 1, Since: 7, Signature: []byte("sig")}
	header := EpochHeader{Version: Version1, Epoch: fixtureEpoch, RosterDigest: f.rosterDigest, BeaconID: fixtureBeaconID, Suite: fixtureSuite, Deadline: 9, Signature: []byte("sig")}

	tests := []struct {
		name      string
		canonical []byte
		digest    Digest
		parse     func([]byte) (canonical []byte, digest Digest, err error)
	}{
		{"member output", f.output("a").Canonical(), f.output("a").Digest(), func(b []byte) ([]byte, Digest, error) {
			m, err := ParseMemberOutput(b)
			return m.Canonical(), m.Digest(), err
		}},
		{"transcript", transcript.Canonical(), transcript.Digest(), func(b []byte) ([]byte, Digest, error) {
			v, err := ParseTranscript(b)
			return v.Canonical(), v.Digest(), err
		}},
		{"selection request", request.Canonical(), request.Digest(), func(b []byte) ([]byte, Digest, error) {
			v, err := ParseSelectionRequest(b)
			return v.Canonical(), v.Digest(), err
		}},
		{"selection result", result.Canonical(), result.Digest(), func(b []byte) ([]byte, Digest, error) {
			v, err := ParseSelectionResult(b)
			return v.Canonical(), v.Digest(), err
		}},
		{"roster entry", entry.Canonical(), entry.Digest(), func(b []byte) ([]byte, Digest, error) {
			v, err := ParseRosterEntry(b)
			return v.Canonical(), v.Digest(), err
		}},
		{"epoch header", header.Canonical(), header.Digest(), func(b []byte) ([]byte, Digest, error) {
			v, err := ParseEpochHeader(b)
			return v.Canonical(), v.Digest(), err
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			canonical, digest, err := tt.parse(tt.canonical)
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if string(canonical) != string(tt.canonical) {
				t.Error("canonical encoding changed across a round trip")
			}
			if digest != tt.digest {
				t.Errorf("digest = %s, want %s", digest, tt.digest)
			}
			if _, _, err := tt.parse(append(slices.Clone(tt.canonical), 0)); err == nil {
				t.Error("parsed a record with trailing bytes")
			}
		})
	}
}

// TestVectorAnchorIsVersionTwoOnly checks that the iroh anchor extension does
// not disturb version-1 encodings: adding an anchor changes the seed, and a
// version-1 transcript encodes exactly as the reference implementation does.
func TestVectorAnchorIsVersionTwoOnly(t *testing.T) {
	f := newFixture()
	v1 := f.transcript()
	anchored := v1
	anchored.Version = Version2
	anchored.Anchor = Digest{0xa1}
	anchored.Seed = Seed(anchored.ResultDigest, anchored)
	anchored.Signature = ed25519.Sign(f.private["a"], anchored.SigningBytes())

	if anchored.Seed == v1.Seed {
		t.Fatal("anchor did not change the seed")
	}
	// Version 2 keeps the finalizer out of the prefix the seed commits to;
	// version 1 keeps the reference layout, which does commit to it.
	relabel := func(t Transcript) []byte {
		t.Finalizer = "z"
		return t.CanonicalWithoutSeed()
	}
	if !bytes.Equal(relabel(anchored), anchored.CanonicalWithoutSeed()) {
		t.Fatal("version-2 seed prefix commits to the finalizer")
	}
	if bytes.Equal(relabel(v1), v1.CanonicalWithoutSeed()) {
		t.Fatal("version-1 seed prefix no longer commits to the finalizer")
	}
	parsed, err := ParseTranscript(anchored.Canonical())
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Anchor != anchored.Anchor || parsed.Digest() != anchored.Digest() {
		t.Fatal("anchored transcript did not round trip")
	}
	bad := v1
	bad.Anchor = Digest{0xa1}
	if err := bad.validate(); err == nil {
		t.Fatal("accepted an anchor on a version-1 transcript")
	}
}

// TestEncoderIsBigEndian pins the wire encoding of the integer forms, which is
// what makes the digests portable.
func TestEncoderIsBigEndian(t *testing.T) {
	e := encoder{}
	e.u16(1)
	e.u32(2)
	e.u64(3)
	e.string("hi")
	want := slices.Concat(
		binary.BigEndian.AppendUint16(nil, 1),
		binary.BigEndian.AppendUint32(nil, 2),
		binary.BigEndian.AppendUint64(nil, 3),
		binary.BigEndian.AppendUint32(nil, 2), []byte("hi"),
	)
	if string(e.b) != string(want) {
		t.Fatalf("encoding = %x, want %x", e.b, want)
	}
	d := decoder{b: e.b}
	if d.u16() != 1 || d.u32() != 2 || d.u64() != 3 || d.string() != "hi" || d.done() != nil {
		t.Fatal("decoder did not invert the encoder")
	}
}
