package timeiroh

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

const testCheckpoint = "example.org/log\n5\nOCEZTF0Y6TnKgYbHqmXqBOOG7EULQwZ2bT/cKxYNEMY=\n"

// testNote returns testCheckpoint signed by a fresh operator key, with the
// operator verifier.
func testNote(t *testing.T) ([]byte, note.Verifier) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, "example.org/log")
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
	msg, err := note.Sign(&note.Note{Text: testCheckpoint}, signer)
	if err != nil {
		t.Fatal(err)
	}
	return msg, verifier
}

// fixedClock returns a clock stuck at t.
func fixedClock(t time.Time) func() time.Time { return func() time.Time { return t } }

// TestCosignatureGolden locks the cosignature/v1 encoding to the bytes the
// sigstoreiroh module produces for the same key material, name, note text,
// and timestamp. The golden was cross-checked against
// sigstoreiroh.Cosigner; both sides also open each other's notes.
func TestCosignatureGolden(t *testing.T) {
	sk := testKey(t, 1)
	id := sk.Public().EndpointID()

	const wantKey = "timeiroh/79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664+93afcd29+BHm1Vi6P5lT5QHixEuipi6eQH4U65pW+1+DjkQutBJZk"
	const wantLine = "— timeiroh/79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664 k6/NKQAAAABlU/EAYWuQmS+ghtYXMUtJsZCGl5DiLRHKd9xpLyNHAZfNoZEU1ZHUqXKNy67tKwL/SbOIW4pDzfF33FMXTetU8ehwCA=="

	if got := VerifierKey(id); got != wantKey {
		t.Errorf("VerifierKey =\n%s\nwant\n%s", got, wantKey)
	}
	msg, _ := testNote(t)
	w := NewWitness(sk, fixedClock(time.Unix(1_700_000_000, 0)))
	cosigned, err := w.Cosign(msg)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSuffix(string(cosigned), "\n"), "\n")
	if got := lines[len(lines)-1]; got != wantLine {
		t.Errorf("cosignature line =\n%s\nwant\n%s", got, wantLine)
	}
}

func TestCosignRoundTrip(t *testing.T) {
	sk := testKey(t, 10)
	id := sk.Public().EndpointID()
	at := time.Unix(1_700_000_123, 0).UTC()
	msg, operator := testNote(t)

	w := NewWitness(sk, fixedClock(at))
	cosigned, err := w.Cosign(msg)
	if err != nil {
		t.Fatal(err)
	}

	// The operator signature must survive cosigning.
	verifier, err := NewVerifier(id)
	if err != nil {
		t.Fatal(err)
	}
	n, err := note.Open(cosigned, note.VerifierList(operator, verifier))
	if err != nil {
		t.Fatal(err)
	}
	if n.Text != testCheckpoint {
		t.Errorf("text = %q, want %q", n.Text, testCheckpoint)
	}
	if len(n.Sigs) != 2 {
		t.Fatalf("verified %d signatures, want 2", len(n.Sigs))
	}

	got, err := Cosignatures(cosigned, []key.EndpointID{id})
	if err != nil {
		t.Fatal(err)
	}
	want := []Cosignature{{Witness: id, Time: at}}
	if len(got) != 1 || got[0].Witness != want[0].Witness || !got[0].Time.Equal(want[0].Time) {
		t.Errorf("Cosignatures = %+v, want %+v", got, want)
	}
}

func TestCosignaturesTampered(t *testing.T) {
	sk := testKey(t, 11)
	id := sk.Public().EndpointID()
	msg, _ := testNote(t)
	w := NewWitness(sk, fixedClock(time.Unix(1_700_000_000, 0)))
	cosigned, err := w.Cosign(msg)
	if err != nil {
		t.Fatal(err)
	}
	// Changing the tree size invalidates every signature over the text.
	tampered := []byte(strings.Replace(string(cosigned), "\n5\n", "\n6\n", 1))
	if _, err := Cosignatures(tampered, []key.EndpointID{id}); err == nil {
		t.Fatal("Cosignatures over a tampered note = nil, want error")
	}
}

func TestAgeThreshold(t *testing.T) {
	msg, _ := testNote(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	ids := make([]key.EndpointID, 3)
	cosigned := msg
	// Witness i cosigns i*10 seconds after base: newest first is w2, w1, w0.
	for i := range ids {
		sk := testKey(t, byte(20+i))
		ids[i] = sk.Public().EndpointID()
		w := NewWitness(sk, fixedClock(base.Add(time.Duration(i)*10*time.Second)))
		var err error
		if cosigned, err = w.Cosign(cosigned); err != nil {
			t.Fatal(err)
		}
	}
	at := base.Add(100 * time.Second)

	tests := []struct {
		name string
		k    int
		want time.Duration
	}{
		{"newest witness", 1, 80 * time.Second},
		{"two of three", 2, 90 * time.Second},
		{"all three", 3, 100 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ageAt(cosigned, ids, tt.k, at)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("age = %v, want %v", got, tt.want)
			}
		})
	}

	if _, err := ageAt(cosigned, ids, 4, at); !errors.Is(err, ErrThreshold) {
		t.Errorf("age with k=4 = %v, want ErrThreshold", err)
	}
	if _, err := ageAt(cosigned, ids[:1], 2, at); !errors.Is(err, ErrThreshold) {
		t.Errorf("age with k above the witness count = %v, want ErrThreshold", err)
	}
	if _, err := ageAt(msg, ids, 1, at); !errors.Is(err, ErrThreshold) {
		t.Errorf("age of an uncosigned note = %v, want ErrThreshold", err)
	}
	if _, err := ageAt(cosigned, ids, 0, at); err == nil {
		t.Error("age with k=0 = nil, want error")
	}
}

func TestFresh(t *testing.T) {
	msg, _ := testNote(t)
	base := time.Unix(1_700_000_000, 0).UTC()
	sk1, sk2 := testKey(t, 30), testKey(t, 31)
	ids := []key.EndpointID{sk1.Public().EndpointID(), sk2.Public().EndpointID()}
	cosigned, err := NewWitness(sk1, fixedClock(base)).Cosign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if cosigned, err = NewWitness(sk2, fixedClock(base)).Cosign(cosigned); err != nil {
		t.Fatal(err)
	}

	defer func(f func() time.Time) { timeNow = f }(timeNow)
	fresh := Fresh(ids, 2, time.Minute)

	tests := []struct {
		name    string
		at      time.Time
		wantErr error
	}{
		{"just cosigned", base, nil},
		{"inside the window", base.Add(59 * time.Second), nil},
		{"at the window edge", base.Add(time.Minute), nil},
		{"past the window", base.Add(61 * time.Second), ErrStale},
		{"long past the window", base.Add(time.Hour), ErrStale},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			timeNow = fixedClock(tt.at)
			err := fresh(cosigned)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("Fresh = %v, want %v", err, tt.wantErr)
			}
		})
	}

	timeNow = fixedClock(base)
	if err := Fresh(ids, 2, time.Minute)(msg); !errors.Is(err, ErrThreshold) {
		t.Errorf("Fresh over an uncosigned note = %v, want ErrThreshold", err)
	}
}

// TestRekorCheckpointFixture reads a real cosigned checkpoint from the
// Sigstore Rekor v2 log and checks that its witness lines are
// cosignature/v1 signatures carrying plausible timestamps. The witnesses
// publish no key material this module can fetch, so the signatures
// themselves are not verified; the fixture pins the wire shape.
//
// Source: https://log2025-1.rekor.sigstore.dev/checkpoint, fetched
// 2026-09-02.
func TestRekorCheckpointFixture(t *testing.T) {
	data, err := os.ReadFile("testdata/rekor-checkpoint.txt")
	if err != nil {
		t.Fatal(err)
	}
	text, sigs, ok := strings.Cut(string(data), "\n\n")
	if !ok {
		t.Fatal("fixture is not a signed note")
	}
	if lines := strings.Split(text, "\n"); len(lines) != 3 || lines[0] != "log2025-1.rekor.sigstore.dev" {
		t.Fatalf("checkpoint text = %q, want a three-line C2SP checkpoint", text)
	}

	var cosignatures, plain int
	for line := range strings.Lines(sigs) {
		line = strings.TrimSuffix(line, "\n")
		if line == "" {
			continue
		}
		rest, ok := strings.CutPrefix(line, "— ")
		if !ok {
			t.Fatalf("signature line %q does not start with the note marker", line)
		}
		name, b64, ok := strings.Cut(rest, " ")
		if !ok {
			t.Fatalf("signature line %q has no signature", line)
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("signature by %q: %v", name, err)
		}
		switch len(raw) {
		case 4 + 64:
			plain++
		case 4 + cosignatureSize:
			cosignatures++
			at, err := cosignatureTime(note.Signature{Name: name, Base64: b64})
			if err != nil {
				t.Fatalf("signature by %q: %v", name, err)
			}
			// The fixture was captured on 2026-09-02; a cosignature
			// timestamp far outside that day means the encoding was
			// read wrong, not that the witness is misbehaving.
			if at.Before(time.Date(2026, 9, 1, 0, 0, 0, 0, time.UTC)) || at.After(time.Date(2026, 9, 3, 0, 0, 0, 0, time.UTC)) {
				t.Errorf("cosignature by %q is dated %s, want the fixture capture day", name, at)
			}
		default:
			t.Fatalf("signature by %q is %d bytes, want %d or %d", name, len(raw), 4+64, 4+cosignatureSize)
		}
	}
	if plain != 1 {
		t.Errorf("found %d plain log signatures, want 1", plain)
	}
	if cosignatures < 2 {
		t.Errorf("found %d witness cosignatures, want at least 2", cosignatures)
	}
	t.Logf("fixture carries %d cosignature/v1 witness lines; signature verification skipped, no witness public keys published", cosignatures)
}
