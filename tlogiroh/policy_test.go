package tlogiroh

import (
	"crypto/rand"
	"testing"

	"golang.org/x/mod/sumdb/note"
)

// TestPolicyOperatorOnly documents the k=0 policy: a checkpoint is accepted
// on the operator signature alone, even when witnesses are configured.
func TestPolicyOperatorOnly(t *testing.T) {
	op, opVerifier, _ := newTestLog(t)
	_, v1 := newTestWitness(t, "witness.one", opVerifier, op.Source())

	policy, err := NewPolicy(testOrigin, opVerifier, []note.Verifier{v1}, 0)
	if err != nil {
		t.Fatal(err)
	}
	msg := appendAndPublish(t, op, 3)
	cp, err := policy.Open(msg)
	if err != nil {
		t.Fatalf("Open uncosigned checkpoint under k=0: %v", err)
	}
	if cp.Tree.N != 3 {
		t.Fatalf("checkpoint size = %d, want 3", cp.Tree.N)
	}

	// The same message fails the same policy at k=1.
	policy1, err := NewPolicy(testOrigin, opVerifier, []note.Verifier{v1}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy1.Open(msg); err == nil {
		t.Fatal("Open uncosigned checkpoint under k=1 succeeded, want ErrWitnessThreshold")
	}
}

// TestPolicyOperatorOnlyRejectsOtherOperator checks that k=0 still requires
// the policy's own operator signature.
func TestPolicyOperatorOnlyRejectsOtherOperator(t *testing.T) {
	op, _, _ := newTestLog(t)
	_, vkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	other, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewPolicy(testOrigin, other, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policy.Open(appendAndPublish(t, op, 1)); err == nil {
		t.Fatal("Open with a foreign operator key succeeded, want error")
	}
}

func TestPolicyThresholdRange(t *testing.T) {
	op, opVerifier, _ := newTestLog(t)
	_, v1 := newTestWitness(t, "witness.one", opVerifier, op.Source())
	witnesses := []note.Verifier{v1}

	for _, k := range []int{-1, 2} {
		if _, err := NewPolicy(testOrigin, opVerifier, witnesses, k); err == nil {
			t.Fatalf("NewPolicy with k=%d succeeded, want error", k)
		}
	}
	if _, err := NewPolicy(testOrigin, opVerifier, witnesses, 1); err != nil {
		t.Fatalf("NewPolicy with k=1: %v", err)
	}
}
