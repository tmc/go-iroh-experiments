package tlogiroh

import (
	"bytes"
	"crypto/rand"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

const testDomain = "bountyiroh/lease/v1"

// newTestConsumer returns a signer and verifier for a consumer note key.
func newTestConsumer(t *testing.T, name string) (note.Signer, note.Verifier) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier
}

// signConsumption returns the signed note message for one consumption.
func signConsumption(t *testing.T, c Consumption, signers ...note.Signer) []byte {
	t.Helper()
	text, err := c.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	msg, err := note.Sign(&note.Note{Text: string(text)}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestConsumptionMarshalRoundTrip(t *testing.T) {
	want := Consumption{Domain: testDomain, LeaseID: "lease-7"}
	text, err := want.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseConsumption(text)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
}

func TestConsumptionMarshalTextErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		c    Consumption
	}{
		{"empty domain", Consumption{LeaseID: "lease-7"}},
		{"empty lease", Consumption{Domain: testDomain}},
		{"newline in domain", Consumption{Domain: "a\nb", LeaseID: "lease-7"}},
		{"newline in lease", Consumption{Domain: testDomain, LeaseID: "a\nb"}},
	} {
		if _, err := tt.c.MarshalText(); err == nil {
			t.Errorf("%s: MarshalText succeeded, want error", tt.name)
		}
	}
}

func TestParseConsumptionErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		text string
	}{
		{"empty", ""},
		{"missing final newline", testDomain + "\nlease-7"},
		{"one line", testDomain + "\n"},
		{"three lines", testDomain + "\nlease-7\nextra\n"},
		{"empty domain", "\nlease-7\n"},
		{"empty lease", testDomain + "\n\n"},
	} {
		if _, err := ParseConsumption([]byte(tt.text)); err == nil {
			t.Errorf("%s: ParseConsumption succeeded, want error", tt.name)
		}
	}
}

func TestConsumptionConflictMarshalRoundTrip(t *testing.T) {
	want := ConsumptionConflict{First: []byte("first message"), Second: []byte("second message")}
	data, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got ConsumptionConflict
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.First, want.First) || !bytes.Equal(got.Second, want.Second) {
		t.Fatalf("round trip = %+v, want %+v", got, want)
	}
}

func TestConsumptionConflictMarshalBinaryErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		c    ConsumptionConflict
	}{
		{"both empty", ConsumptionConflict{}},
		{"missing first", ConsumptionConflict{Second: []byte("b")}},
		{"missing second", ConsumptionConflict{First: []byte("a")}},
	} {
		if _, err := tt.c.MarshalBinary(); err == nil {
			t.Errorf("%s: MarshalBinary succeeded, want error", tt.name)
		}
	}
}

func TestConsumptionConflictUnmarshalErrors(t *testing.T) {
	for _, tt := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"truncated first", []byte{10, 'a'}},
		{"missing second", []byte{1, 'a'}},
		{"trailing garbage", append([]byte{1, 'a', 1, 'b'}, 'x')},
	} {
		var c ConsumptionConflict
		if err := c.UnmarshalBinary(tt.data); err == nil {
			t.Errorf("%s: UnmarshalBinary succeeded, want error", tt.name)
		}
	}
}

func TestVerifyConsumptionConflict(t *testing.T) {
	signerA, verifierA := newTestConsumer(t, "worker-a.example.org")
	signerB, verifierB := newTestConsumer(t, "worker-b.example.org")
	// twinB shares worker-b's key name but not its key, so signer identity
	// cannot rest on the name alone.
	signerTwinB, verifierTwinB := newTestConsumer(t, "worker-b.example.org")
	signerC, _ := newTestConsumer(t, "worker-c.example.org")

	admitted := note.VerifierList(verifierA, verifierB, verifierTwinB)

	lease := Consumption{Domain: testDomain, LeaseID: "lease-7"}
	other := Consumption{Domain: testDomain, LeaseID: "lease-8"}
	foreign := Consumption{Domain: "otheriroh/lease/v1", LeaseID: "lease-7"}

	byA := signConsumption(t, lease, signerA)
	byB := signConsumption(t, lease, signerB)
	byTwinB := signConsumption(t, lease, signerTwinB)
	byAOther := signConsumption(t, other, signerA)
	byBForeign := signConsumption(t, foreign, signerB)
	byUnadmitted := signConsumption(t, lease, signerC)
	byBoth := signConsumption(t, lease, signerA, signerB)

	for _, tt := range []struct {
		name  string
		proof ConsumptionConflict
		want  string // contested lease, empty when an error is expected
	}{
		{"two distinct consumers of one lease", ConsumptionConflict{First: byA, Second: byB}, "lease-7"},
		{"distinct keys sharing a name", ConsumptionConflict{First: byB, Second: byTwinB}, "lease-7"},
		{"same consumer twice", ConsumptionConflict{First: byA, Second: byA}, ""},
		{"same consumer, different leases", ConsumptionConflict{First: byA, Second: byAOther}, ""},
		{"different consumers, different leases", ConsumptionConflict{First: byB, Second: byAOther}, ""},
		{"second record names another domain", ConsumptionConflict{First: byA, Second: byBForeign}, ""},
		{"second record signed by an unadmitted key", ConsumptionConflict{First: byA, Second: byUnadmitted}, ""},
		{"record carrying two admitted signatures", ConsumptionConflict{First: byBoth, Second: byB}, ""},
		{"malformed second message", ConsumptionConflict{First: byA, Second: []byte("junk")}, ""},
		{"empty proof", ConsumptionConflict{}, ""},
	} {
		got, err := VerifyConsumptionConflict(tt.proof, testDomain, admitted)
		switch {
		case tt.want == "" && err == nil:
			t.Errorf("%s: VerifyConsumptionConflict = %q, want error", tt.name, got)
		case tt.want != "" && err != nil:
			t.Errorf("%s: VerifyConsumptionConflict: %v", tt.name, err)
		case tt.want != "" && got != tt.want:
			t.Errorf("%s: contested lease = %q, want %q", tt.name, got, tt.want)
		}
	}
}

// TestVerifyEquivocationDoesNotFireOnConsumptionConflict is the second half
// of the cross-worker consumption conflict row of
// docs/experiment-ideas/foundations/fault-testing-contract.md:170: "two
// different signers each validly consuming one lease: must be detected as a
// consumption conflict, and the same-author fork checker must be shown NOT
// to fire on it".
//
// VerifyEquivocation takes a single operator key, so it can only report a
// fork by one author. Two different consumers each signing one lease is not
// a fork, and no choice of operator key makes it report one. Citing
// VerifyEquivocation for this case is error class F in
// trust-evidence-and-authority.md.
func TestVerifyEquivocationDoesNotFireOnConsumptionConflict(t *testing.T) {
	signerA, verifierA := newTestConsumer(t, "worker-a.example.org")
	signerB, verifierB := newTestConsumer(t, "worker-b.example.org")
	admitted := note.VerifierList(verifierA, verifierB)

	lease := Consumption{Domain: testDomain, LeaseID: "lease-7"}
	byA := signConsumption(t, lease, signerA)
	byB := signConsumption(t, lease, signerB)

	// First half: the conflict is detected.
	got, err := VerifyConsumptionConflict(ConsumptionConflict{First: byA, Second: byB}, testDomain, admitted)
	if err != nil {
		t.Fatalf("VerifyConsumptionConflict: %v", err)
	}
	if got != lease.LeaseID {
		t.Fatalf("contested lease = %q, want %q", got, lease.LeaseID)
	}

	// Second half: the same-author fork checker does not fire on the same
	// inputs, under either consumer's key and in either order.
	equiv := Equivocation{First: byA, Second: byB}
	for _, operator := range []note.Verifier{verifierA, verifierB} {
		for _, proof := range []Equivocation{equiv, {First: equiv.Second, Second: equiv.First}} {
			if n, err := VerifyEquivocation(proof, testDomain, operator); err == nil {
				t.Errorf("VerifyEquivocation under %s reported an equivocation at tree size %d", operator.Name(), n)
			}
		}
	}
}
