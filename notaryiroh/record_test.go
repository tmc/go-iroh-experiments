package notaryiroh

import (
	"reflect"
	"testing"

	"github.com/tmc/go-iroh/key"
)

// testKey returns a deterministic secret key for seed.
func testKey(t *testing.T, seed byte) key.SecretKey {
	t.Helper()
	var b [32]byte
	for i := range b {
		b[i] = seed + byte(i)
	}
	return key.NewSecretKey(b)
}

// testIdentity returns an identity distinguishable by seed.
func testIdentity(seed byte) Identity {
	var cdhash [32]byte
	for i := range cdhash {
		cdhash[i] = seed ^ byte(i)
	}
	return Identity{CDHash: cdhash, Identifier: "com.example.tool", TeamID: "TEAM1234", Format: FormatMachO}
}

// testRecords returns one signed record of each kind, all by k.
func testRecords(t *testing.T, k key.SecretKey) []Record {
	t.Helper()
	id := testIdentity(1)
	sub, err := NewSubmission(id, [32]byte{9}, k)
	if err != nil {
		t.Fatal(err)
	}
	verdict, err := NewVerdict(id.CDHash, true, "scanned", k)
	if err != nil {
		t.Fatal(err)
	}
	revocation, err := NewRevocation(id.CDHash, "malware", k)
	if err != nil {
		t.Fatal(err)
	}
	return []Record{{Submission: &sub}, {Verdict: &verdict}, {Revocation: &revocation}}
}

func TestRecordRoundTrip(t *testing.T) {
	k := testKey(t, 1)
	for _, rec := range testRecords(t, k) {
		t.Run(rec.Kind().String(), func(t *testing.T) {
			data, err := rec.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			if Kind(data[0]) != rec.Kind() {
				t.Fatalf("encoded kind = %d, want %d", data[0], rec.Kind())
			}
			got, err := ParseRecord(data)
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, rec) {
				t.Errorf("round trip = %+v, want %+v", got, rec)
			}
			if got.CDHash() != rec.CDHash() {
				t.Errorf("cdhash = %x, want %x", got.CDHash(), rec.CDHash())
			}
			if got.Signer() != k.Public().Bytes() {
				t.Errorf("signer = %x, want %x", got.Signer(), k.Public().Bytes())
			}
		})
	}
}

func TestRecordTamper(t *testing.T) {
	k := testKey(t, 1)
	other := testKey(t, 100)
	for _, rec := range testRecords(t, k) {
		t.Run(rec.Kind().String(), func(t *testing.T) {
			data, err := rec.MarshalBinary()
			if err != nil {
				t.Fatal(err)
			}
			// Flipping any byte of the body must break the signature or
			// the encoding; either way the record must not parse.
			for i := 1; i < len(data); i++ {
				tampered := append([]byte(nil), data...)
				tampered[i] ^= 0x80
				if _, err := ParseRecord(tampered); err == nil {
					t.Fatalf("record with byte %d flipped verified", i)
				}
			}
			// The kind byte selects a different body, which must not decode
			// as this one.
			for _, kind := range []Kind{KindSubmission, KindVerdict, KindRevocation, 42} {
				if kind == rec.Kind() {
					continue
				}
				tampered := append([]byte(nil), data...)
				tampered[0] = byte(kind)
				if _, err := ParseRecord(tampered); err == nil {
					t.Errorf("record relabeled as %s verified", kind)
				}
			}
			// A record re-signed by another key must not verify as the
			// original signer's.
			var reSigned Record
			switch {
			case rec.Submission != nil:
				s := *rec.Submission
				s.Developer = other.Public().Bytes()
				reSigned = Record{Submission: &s}
			case rec.Verdict != nil:
				v := *rec.Verdict
				v.Notary = other.Public().Bytes()
				reSigned = Record{Verdict: &v}
			case rec.Revocation != nil:
				r := *rec.Revocation
				r.Notary = other.Public().Bytes()
				reSigned = Record{Revocation: &r}
			}
			if err := reSigned.Verify(); err == nil {
				t.Error("record attributed to another key verified")
			}
		})
	}
}

func TestRecordMalformed(t *testing.T) {
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"unknown kind", []byte{9, 0, 0}},
		{"truncated body", []byte{byte(KindVerdict)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var r Record
			if err := r.UnmarshalBinary(tt.data); err == nil {
				t.Error("UnmarshalBinary() succeeded, want error")
			}
			if r.Kind() != 0 {
				t.Errorf("failed decode left kind %v", r.Kind())
			}
		})
	}
}

func TestSignature(t *testing.T) {
	k := testKey(t, 5)
	id := testIdentity(7)
	sig, err := Sign(id, k)
	if err != nil {
		t.Fatal(err)
	}
	if err := sig.Verify(id); err != nil {
		t.Fatalf("Verify() = %v, want nil", err)
	}
	data, err := sig.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got Signature
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if got != sig {
		t.Fatalf("round trip = %+v, want %+v", got, sig)
	}
	if err := got.Verify(testIdentity(8)); err == nil {
		t.Error("signature verified against another identity")
	}
	got.Sig[0] ^= 1
	if err := got.Verify(id); err == nil {
		t.Error("tampered signature verified")
	}
}
