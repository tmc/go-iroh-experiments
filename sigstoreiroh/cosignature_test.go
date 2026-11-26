package sigstoreiroh

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"golang.org/x/mod/sumdb/note"
)

// rekorFixture returns the real Rekor checkpoint captured in testdata.
func rekorFixture(t *testing.T) []byte {
	t.Helper()
	msg, err := os.ReadFile("testdata/rekor-checkpoint.txt")
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// unverifiedNote parses a signed note without checking any signature and
// moves its signature lines where note.Sign will keep them.
func unverifiedNote(t *testing.T, msg []byte) *note.Note {
	t.Helper()
	n, err := note.Open(msg, note.VerifierList())
	unverified, ok := errors.AsType[*note.UnverifiedNoteError](err)
	if !ok {
		t.Fatalf("note.Open = %v, want an unverified note", err)
	}
	n = unverified.Note
	n.Sigs, n.UnverifiedSigs = n.UnverifiedSigs, nil
	return n
}

// rekorPolicy returns a policy for the embedded Rekor keys.
func rekorPolicy(t *testing.T, k int, maxAge time.Duration) *Policy {
	t.Helper()
	log, err := RekorLog()
	if err != nil {
		t.Fatal(err)
	}
	witnesses, err := RekorWitnesses()
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPolicy(log, witnesses, k, maxAge)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRekorCheckpoint verifies a real Rekor checkpoint, its log signature,
// and every witness cosignature it carries, against the keys keys.go
// embeds.
func TestRekorCheckpoint(t *testing.T) {
	msg := rekorFixture(t)
	p := rekorPolicy(t, len(RekorWitnessKeys), 0)
	cp, cosigs, err := p.Open(msg)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Origin != RekorOrigin {
		t.Errorf("origin = %q, want %q", cp.Origin, RekorOrigin)
	}
	if cp.Tree.N <= 0 {
		t.Errorf("tree size = %d, want positive", cp.Tree.N)
	}
	if len(cosigs) != len(RekorWitnessKeys) {
		t.Fatalf("verified %d cosignatures, want %d", len(cosigs), len(RekorWitnessKeys))
	}
	for _, c := range cosigs {
		if c.Time.IsZero() || c.Time.After(time.Now().Add(24*time.Hour)) {
			t.Errorf("cosignature by %s carries implausible time %v", c.Name, c.Time)
		}
		t.Logf("%s cosigned size %d at %v", c.Name, cp.Tree.N, c.Time)
	}
}

// TestRekorCheckpointTampered checks that a cosignature is bound to its
// timestamp: flipping a bit of the timestamp, which is signed data and not
// a separate field, must fail verification rather than shift the time.
func TestRekorCheckpointTampered(t *testing.T) {
	msg := rekorFixture(t)
	tampered := tamperTimestamp(t, msg, "witness.stagemole.eu")
	p := rekorPolicy(t, 0, 0)
	if _, _, err := p.Open(tampered); err == nil {
		t.Fatal("policy accepted a checkpoint with a tampered cosignature timestamp")
	} else if _, ok := errors.AsType[*note.InvalidSignatureError](err); !ok {
		t.Fatalf("Open = %v, want an invalid signature error", err)
	}
}

// tamperTimestamp flips a bit in the timestamp of one witness's
// cosignature line.
func tamperTimestamp(t *testing.T, msg []byte, name string) []byte {
	t.Helper()
	lines := strings.SplitAfter(string(msg), "\n")
	for i, line := range lines {
		rest, ok := strings.CutPrefix(strings.TrimSuffix(line, "\n"), "— "+name+" ")
		if !ok {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(rest)
		if err != nil {
			t.Fatal(err)
		}
		raw[4+7] ^= 1 // low byte of the big-endian timestamp
		lines[i] = "— " + name + " " + base64.StdEncoding.EncodeToString(raw) + "\n"
		return []byte(strings.Join(lines, ""))
	}
	t.Fatalf("no cosignature by %q in the fixture", name)
	return nil
}

// TestCosign emits a cosignature/v1 signature and verifies it back,
// including that it survives alongside signatures by unknown keys.
func TestCosign(t *testing.T) {
	skey, vkey, err := GenerateCosignerKey(rand.Reader, "witness.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCosigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1700000000, 0).UTC()
	c.Now = func() time.Time { return at }
	v, err := NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	if v.Name() != c.Name() || v.KeyHash() != c.KeyHash() {
		t.Fatalf("verifier %s+%08x does not match cosigner %s+%08x", v.Name(), v.KeyHash(), c.Name(), c.KeyHash())
	}

	// Cosign a real checkpoint, whose own signatures this cosigner cannot
	// verify: the unknown signatures must survive.
	msg, err := note.Sign(unverifiedNote(t, rekorFixture(t)), c)
	if err != nil {
		t.Fatal(err)
	}
	cosigs, err := Cosignatures(msg, []note.Verifier{v})
	if err != nil {
		t.Fatal(err)
	}
	if len(cosigs) != 1 || !cosigs[0].Time.Equal(at) {
		t.Fatalf("Cosignatures = %+v, want one at %v", cosigs, at)
	}
	if !bytes.Contains(msg, []byte("— log2025-1.rekor.sigstore.dev ")) {
		t.Error("cosigning dropped the log signature")
	}
}

// TestFreshness checks the policy's staleness window: a checkpoint is fresh
// while a cosignature is inside it and stale once the clock passes it.
func TestFreshness(t *testing.T) {
	now := time.Unix(1700000000, 0).UTC()
	log, err := RekorLog()
	if err != nil {
		t.Fatal(err)
	}
	skey, vkey, err := GenerateCosignerKey(rand.Reader, "witness.example.com")
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCosigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	c.Now = func() time.Time { return now }
	v, err := NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	msg, err := note.Sign(unverifiedNote(t, rekorFixture(t)), c)
	if err != nil {
		t.Fatal(err)
	}

	clock := now
	p, err := NewPolicy(log, []note.Verifier{v}, 1, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	p.Now = func() time.Time { return clock }
	if _, _, err := p.Open(msg); err != nil {
		t.Fatalf("fresh checkpoint rejected: %v", err)
	}
	clock = now.Add(2 * time.Hour)
	if _, _, err := p.Open(msg); !errors.Is(err, ErrStale) {
		t.Fatalf("Open after the window = %v, want ErrStale", err)
	}
}

// TestPolicyThreshold checks that a policy counts only cosignatures it can
// verify, and reports a shortfall as ErrWitnessThreshold.
func TestPolicyThreshold(t *testing.T) {
	msg := rekorFixture(t)
	if _, _, err := rekorPolicy(t, len(RekorWitnessKeys), 0).Open(msg); err != nil {
		t.Fatalf("K = all witnesses: %v", err)
	}
	log, err := RekorLog()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewPolicy(log, nil, 1, 0); err == nil {
		t.Error("NewPolicy accepted a threshold above the witness count")
	}
	_, vkey, err := GenerateCosignerKey(rand.Reader, "witness.absent.example")
	if err != nil {
		t.Fatal(err)
	}
	absent, err := NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPolicy(log, []note.Verifier{absent}, 1, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := p.Open(msg); !errors.Is(err, tlogiroh.ErrWitnessThreshold) {
		t.Fatalf("Open with an absent witness = %v, want ErrWitnessThreshold", err)
	}
}

func TestVerifierKeys(t *testing.T) {
	for _, tt := range []struct {
		name string
		vkey string
		ok   bool
	}{
		{"log key", RekorKey, true},
		{"witness key", RekorWitnessKeys[0], true},
		{"bad hash", "witness.stagemole.eu+00000000+BEqSG3yu9YrmcM3BHvQYTxwFj3uSWakQepafafpUqklv", false},
		{"no plus", "witness.stagemole.eu", false},
		{"bad base64", "witness.stagemole.eu+67f7aea0+!!!", false},
		{"unknown algorithm", "", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewVerifier(tt.vkey)
			if (err == nil) != tt.ok {
				t.Fatalf("NewVerifier(%q) = %v, want ok=%v", tt.vkey, err, tt.ok)
			}
		})
	}
}
