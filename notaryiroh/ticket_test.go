package notaryiroh

import (
	"context"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const testOrigin = "example.org/notary-test"

// testEcosystem is one in-memory log with a mirror over it and the policy
// an assessor would be configured with.
type testEcosystem struct {
	op     *Operator
	signer note.Signer
	mirror *Mirror
	policy Policy
}

// newTestEcosystem returns a log whose policy names the given notaries and
// requires notaryK of them.
func newTestEcosystem(t *testing.T, notaries []key.SecretKey, notaryK int) *testEcosystem {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	log, err := tlogiroh.NewOperator(testOrigin, signer)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	logPolicy, err := tlogiroh.NewPolicy(testOrigin, verifier, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	policy := Policy{Origin: testOrigin, OperatorKey: vkey, NotaryK: notaryK}
	for _, n := range notaries {
		policy.Notaries = append(policy.Notaries, n.Public())
	}
	if err := policy.Check(); err != nil {
		t.Fatal(err)
	}
	return &testEcosystem{
		op:     &Operator{Log: log},
		signer: signer,
		mirror: NewMirror(tlogiroh.NewClient(logPolicy, log.Source())),
		policy: policy,
	}
}

// append adds records to the log and catches the mirror up.
func (e *testEcosystem) append(t *testing.T, records ...Record) {
	t.Helper()
	ctx := context.Background()
	for _, r := range records {
		if _, err := e.op.Append(ctx, r, nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := e.mirror.Sync(ctx); err != nil {
		t.Fatal(err)
	}
}

// notarize signs a submission by dev and allow verdicts by each notary,
// appends them, and returns the identity and detached signature.
func (e *testEcosystem) notarize(t *testing.T, dev key.SecretKey, notaries []key.SecretKey, seed byte) (Identity, Signature) {
	t.Helper()
	id := testIdentity(seed)
	sig, err := Sign(id, dev)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewSubmission(id, [32]byte{seed}, dev)
	if err != nil {
		t.Fatal(err)
	}
	records := []Record{{Submission: &sub}}
	for _, n := range notaries {
		v, err := NewVerdict(id.CDHash, true, "scanned", n)
		if err != nil {
			t.Fatal(err)
		}
		records = append(records, Record{Verdict: &v})
	}
	e.append(t, records...)
	return id, sig
}

func TestTicketAssess(t *testing.T) {
	dev := testKey(t, 1)
	notaries := []key.SecretKey{testKey(t, 10), testKey(t, 20)}
	e := newTestEcosystem(t, notaries, 2)
	id, sig := e.notarize(t, dev, notaries, 3)

	ticket, err := e.mirror.Ticket(id.CDHash, e.policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(ticket.Entries) != 3 {
		t.Fatalf("ticket has %d entries, want 3", len(ticket.Entries))
	}
	data, err := ticket.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got Ticket
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}

	assessor := &Assessor{Policy: e.policy, Revocations: e.mirror}
	if as := assessor.Assess(id, sig, &got); as.Err() != nil {
		t.Fatalf("assess failed:\n%v", as)
	}

	t.Run("corrupt proof", func(t *testing.T) {
		bad := *ticket
		bad.Entries = append([]TicketEntry(nil), ticket.Entries...)
		entry := bad.Entries[1]
		entry.Proof = append(tlog.RecordProof(nil), entry.Proof...)
		entry.Proof[0][0] ^= 1
		bad.Entries[1] = entry
		as := assessor.Assess(id, sig, &bad)
		if as.Err() == nil {
			t.Fatal("assess accepted a corrupted inclusion proof")
		}
		if !strings.Contains(as.Err().Error(), "inclusion proofs") {
			t.Errorf("err = %v, want an inclusion proof failure", as.Err())
		}
	})

	t.Run("wrong file", func(t *testing.T) {
		if as := assessor.Assess(testIdentity(99), sig, ticket); as.Err() == nil {
			t.Fatal("assess accepted a ticket for another file")
		}
	})

	t.Run("threshold not met", func(t *testing.T) {
		strict := e.policy
		strict.NotaryK = 3
		strict.Notaries = append(strict.Notaries, testKey(t, 30).Public())
		if _, err := e.mirror.Ticket(id.CDHash, strict); err == nil {
			t.Fatal("mirror issued a ticket below the notary threshold")
		}
		// A ticket that met a weaker policy must fail a stricter assessor.
		strictAssessor := &Assessor{Policy: strict, Revocations: e.mirror}
		as := strictAssessor.Assess(id, sig, ticket)
		if as.Err() == nil {
			t.Fatal("assess accepted a ticket below the notary threshold")
		}
		if !strings.Contains(as.Err().Error(), "notary verdicts") {
			t.Errorf("err = %v, want a notary verdict failure", as.Err())
		}
	})

	t.Run("unknown notary", func(t *testing.T) {
		stranger := e.policy
		stranger.Notaries = []key.PublicKey{testKey(t, 40).Public(), testKey(t, 50).Public()}
		as := (&Assessor{Policy: stranger, Revocations: e.mirror}).Assess(id, sig, ticket)
		if as.Err() == nil {
			t.Fatal("assess accepted verdicts by notaries the policy does not know")
		}
	})

	t.Run("revoked", func(t *testing.T) {
		r, err := NewRevocation(id.CDHash, "malware", notaries[0])
		if err != nil {
			t.Fatal(err)
		}
		e.append(t, Record{Revocation: &r})
		as := assessor.Assess(id, sig, ticket)
		if as.Err() == nil {
			t.Fatal("assess accepted a revoked cdhash")
		}
		if !strings.Contains(as.Err().Error(), "malware") {
			t.Errorf("err = %v, want the revocation reason", as.Err())
		}
		// The revocation is learned from the log; the same revocation
		// arriving only over the gossip flood must count too.
		flooded := new(Revocations)
		if err := flooded.Add(r); err != nil {
			t.Fatal(err)
		}
		as = (&Assessor{Policy: e.policy, Revocations: flooded}).Assess(id, sig, ticket)
		if as.Err() == nil {
			t.Fatal("assess ignored a flooded revocation")
		}
	})
}

// TestTicketAgainstStoredHead checks how a ticket relates to the head the
// assessor already holds: an older prefix of the same log is still valid,
// but a checkpoint that disagrees with the stored head at the same tree
// size is a split view and must be refused.
func TestTicketAgainstStoredHead(t *testing.T) {
	dev := testKey(t, 1)
	notaries := []key.SecretKey{testKey(t, 10)}
	e := newTestEcosystem(t, notaries, 1)
	id, sig := e.notarize(t, dev, notaries, 3)
	ticket, err := e.mirror.Ticket(id.CDHash, e.policy)
	if err != nil {
		t.Fatal(err)
	}

	// Grow the log past the ticket's checkpoint and store the newer head.
	e.notarize(t, dev, notaries, 4)
	head := e.mirror.Client().HeadNote()

	assessor := &Assessor{Policy: e.policy, Head: head, Revocations: e.mirror}
	if as := assessor.Assess(id, sig, ticket); as.Err() != nil {
		t.Fatalf("assess rejected a stapled ticket after the log grew:\n%v", as)
	}
	fresh, err := e.mirror.Ticket(id.CDHash, e.policy)
	if err != nil {
		t.Fatal(err)
	}
	if as := assessor.Assess(id, sig, fresh); as.Err() != nil {
		t.Fatalf("assess failed on a fresh ticket:\n%v", as)
	}

	// A ticket carrying a split view at the size of the stored head must
	// be refused: the entries may be provable, but the tree is not the one
	// the assessor accepted.
	split := *fresh
	split.Checkpoint = e.twinCheckpoint(t, e.mirror.Size())
	as := assessor.Assess(id, sig, &split)
	if as.Err() == nil {
		t.Fatal("assess accepted a checkpoint disagreeing with the stored head")
	}
	if !strings.Contains(as.Err().Error(), "disagree at size") {
		t.Errorf("err = %v, want a split-view failure", as.Err())
	}
}

// TestRevocationsOutsideTheLog checks the paths that accept a revocation
// learned from the gossip flood rather than from the log: the signature is
// verified, an unsigned one is refused, and the first one seen wins.
func TestRevocationsOutsideTheLog(t *testing.T) {
	notaries := []key.SecretKey{testKey(t, 10)}
	e := newTestEcosystem(t, notaries, 1)
	id := testIdentity(3)
	r, err := NewRevocation(id.CDHash, "malware", notaries[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, set := range []interface {
		RevocationSet
		add(Revocation) error
	}{mirrorSet{e.mirror}, revocationsSet{new(Revocations)}} {
		if _, ok := set.Revoked(id.CDHash); ok {
			t.Fatal("empty set reports a revocation")
		}
		bad := r
		bad.Sig[0] ^= 1
		if err := set.add(bad); err == nil {
			t.Error("added a revocation whose signature does not verify")
		}
		if err := set.add(r); err != nil {
			t.Fatal(err)
		}
		got, ok := set.Revoked(id.CDHash)
		if !ok || got.Reason != "malware" {
			t.Fatalf("Revoked() = %+v %v, want the flooded revocation", got, ok)
		}
		later, err := NewRevocation(id.CDHash, "second", notaries[0])
		if err != nil {
			t.Fatal(err)
		}
		if err := set.add(later); err != nil {
			t.Fatal(err)
		}
		if got, _ := set.Revoked(id.CDHash); got.Reason != "malware" {
			t.Errorf("later revocation replaced the first: %q", got.Reason)
		}
	}
}

// mirrorSet and revocationsSet give the two RevocationSet implementations a
// common way to record a revocation learned outside the log.
type mirrorSet struct{ *Mirror }

func (s mirrorSet) add(r Revocation) error { return s.AddRevocation(r) }

type revocationsSet struct{ *Revocations }

func (s revocationsSet) add(r Revocation) error { return s.Add(r) }

// twinCheckpoint returns a signed checkpoint of the given size for a
// different tree, as an equivocating operator would produce.
func (e *testEcosystem) twinCheckpoint(t *testing.T, size int64) []byte {
	t.Helper()
	ctx := context.Background()
	twin, err := tlogiroh.NewOperator(testOrigin, e.signer)
	if err != nil {
		t.Fatal(err)
	}
	for twin.Size() < size {
		if _, err := twin.Append(ctx, []byte("twin")); err != nil {
			t.Fatal(err)
		}
	}
	msg, err := twin.Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func TestPolicyRoundTrip(t *testing.T) {
	notaries := []key.SecretKey{testKey(t, 10), testKey(t, 20)}
	e := newTestEcosystem(t, notaries, 2)
	e.policy.MaxAge = 36 * time.Hour
	text, err := e.policy.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParsePolicy(text)
	if err != nil {
		t.Fatalf("ParsePolicy(%q): %v", text, err)
	}
	if got.Origin != e.policy.Origin || got.OperatorKey != e.policy.OperatorKey ||
		got.NotaryK != e.policy.NotaryK || got.MaxAge != e.policy.MaxAge ||
		len(got.Notaries) != len(e.policy.Notaries) {
		t.Fatalf("round trip = %+v, want %+v", got, e.policy)
	}
	for i, n := range got.Notaries {
		if !n.Equal(e.policy.Notaries[i]) {
			t.Errorf("notary %d = %v, want %v", i, n, e.policy.Notaries[i])
		}
	}
}

func TestPolicyBad(t *testing.T) {
	tests := []struct{ name, text string }{
		{"empty", ""},
		{"no operator", "origin example.org/log\n"},
		{"unknown directive", "origin example.org/log\nwhat now\n"},
		{"bad notary key", "origin example.org/log\nnotary zzz\n"},
		{"threshold above notaries", "origin example.org/log\nnotary-k 2\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParsePolicy([]byte(tt.text)); err == nil {
				t.Error("ParsePolicy() succeeded, want error")
			}
		})
	}
}
