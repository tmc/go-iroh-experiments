package notaryiroh

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"golang.org/x/mod/sumdb/tlog"
)

// A RevocationSet reports the revocations an assessor knows about. A
// [Mirror] is one; so is [Revocations].
type RevocationSet interface {
	Revoked(cdhash [32]byte) (Revocation, bool)
}

// Revocations is an in-memory RevocationSet, the local cache an assessor
// keeps of the revocations it has seen in the log or on the gossip flood.
// The zero value is ready to use, and a Revocations is safe for concurrent
// use: an assessor fills it from a gossip goroutine while assessing.
type Revocations struct {
	mu sync.Mutex
	m  map[[32]byte]Revocation
}

// Revoked implements [RevocationSet].
func (rs *Revocations) Revoked(cdhash [32]byte) (Revocation, bool) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	r, ok := rs.m[cdhash]
	return r, ok
}

// Add verifies r and records it, keeping the first revocation seen for a
// cdhash.
func (rs *Revocations) Add(r Revocation) error {
	if err := r.Verify(); err != nil {
		return err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if rs.m == nil {
		rs.m = make(map[[32]byte]Revocation)
	}
	if _, ok := rs.m[r.CDHash]; !ok {
		rs.m[r.CDHash] = r
	}
	return nil
}

// A Check is one assessment rule and its outcome. Err is nil when the rule
// passed.
type Check struct {
	Name string
	Err  error
}

// String renders the check the way spctl --assess reports one.
func (c Check) String() string {
	if c.Err == nil {
		return c.Name + ": ok"
	}
	return c.Name + ": " + c.Err.Error()
}

// An Assessment is the ordered result of assessing a file: one Check per
// rule, up to and including the first that failed.
type Assessment struct {
	Checks []Check
}

// Err returns the first failure, or nil if every rule passed.
func (a Assessment) Err() error {
	for _, c := range a.Checks {
		if c.Err != nil {
			return fmt.Errorf("%s: %w", c.Name, c.Err)
		}
	}
	return nil
}

// String renders one line per check.
func (a Assessment) String() string {
	var b strings.Builder
	for _, c := range a.Checks {
		b.WriteString(c.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// An Assessor is this experiment's Gatekeeper: it decides whether a file
// may be trusted, using only a [Policy], the file, its developer signature,
// its ticket, and locally cached revocations. Nothing is fetched.
//
// Head is the signed checkpoint the assessor last accepted, and Observed
// when it accepted it; both are zero on a machine that has never seen the
// log. They give the assessment its split-view and freshness checks: a
// ticket may not disagree with the stored head at the same tree size, and
// with Policy.MaxAge set the assessor refuses to decide on a view of the
// log older than that, since revocations it has not heard about may exist.
type Assessor struct {
	Policy      Policy
	Head        []byte    // last accepted signed checkpoint note, or nil
	Observed    time.Time // when Head was accepted; zero if unknown
	Revocations RevocationSet
}

// Assess checks id, sig, and t against the assessor's policy and returns
// the rules it applied, stopping at the first failure. Use
// [Assessment.Err] for the verdict.
func (a *Assessor) Assess(id Identity, sig Signature, t *Ticket) Assessment {
	var as Assessment
	check := func(name string, err error) bool {
		as.Checks = append(as.Checks, Check{Name: name, Err: err})
		return err == nil
	}

	if !check("identity", a.checkIdentity(id, t)) {
		return as
	}
	if !check("developer signature", sig.Verify(id)) {
		return as
	}
	cp, err := a.checkCheckpoint(t)
	if !check("log checkpoint", err) {
		return as
	}
	records, err := a.checkInclusion(cp, t)
	if !check("inclusion proofs", err) {
		return as
	}
	if !check("notary verdicts", a.checkVerdicts(id, sig, records)) {
		return as
	}
	check("revocation", a.checkRevocation(id.CDHash))
	return as
}

// checkIdentity confirms the file hashes to the cdhash the ticket is for.
func (a *Assessor) checkIdentity(id Identity, t *Ticket) error {
	if t == nil {
		return errors.New("no ticket")
	}
	if t.Version != TicketVersion {
		return fmt.Errorf("ticket version %d, want %d", t.Version, TicketVersion)
	}
	if id.CDHash != t.CDHash {
		return fmt.Errorf("file is %x, ticket is for %x", id.CDHash, t.CDHash)
	}
	return nil
}

// checkCheckpoint opens the ticket's checkpoint under the policy and
// compares it with the assessor's stored head.
//
// A ticket naming a smaller tree than the stored head is not a rollback:
// it is an older, still valid prefix of the same log, and a stapled ticket
// would otherwise expire the moment the log grew. What a stale ticket
// cannot do is hide a later revocation, because revocations are checked
// against the assessor's own view of the log. The rollback that does
// matter is a split view: a checkpoint that disagrees with the stored head
// at the same tree size.
func (a *Assessor) checkCheckpoint(t *Ticket) (tlogiroh.Checkpoint, error) {
	logPolicy, err := a.Policy.Log()
	if err != nil {
		return tlogiroh.Checkpoint{}, err
	}
	cp, err := logPolicy.Open(t.Checkpoint)
	if err != nil {
		return tlogiroh.Checkpoint{}, err
	}
	if len(a.Head) > 0 {
		head, err := logPolicy.Open(a.Head)
		if err != nil {
			return tlogiroh.Checkpoint{}, fmt.Errorf("stored head: %w", err)
		}
		if cp.Tree.N == head.Tree.N && cp.Tree.Hash != head.Tree.Hash {
			return tlogiroh.Checkpoint{}, fmt.Errorf("%w: ticket and stored head disagree at size %d", tlogiroh.ErrRollback, cp.Tree.N)
		}
		if a.Policy.MaxAge > 0 && !a.Observed.IsZero() {
			if age := time.Since(a.Observed); age > a.Policy.MaxAge {
				return tlogiroh.Checkpoint{}, fmt.Errorf("log last seen %v ago, policy allows %v", age.Round(time.Second), a.Policy.MaxAge)
			}
		}
	}
	return cp, nil
}

// checkInclusion verifies every ticket entry against the checkpoint and
// returns the records it carries.
func (a *Assessor) checkInclusion(cp tlogiroh.Checkpoint, t *Ticket) ([]Record, error) {
	records, err := t.Records()
	if err != nil {
		return nil, err
	}
	for _, e := range t.Entries {
		if err := tlog.CheckRecord(e.Proof, cp.Tree.N, cp.Tree.Hash, e.Index, tlog.RecordHash(e.Record)); err != nil {
			return nil, fmt.Errorf("entry %d: %w", e.Index, err)
		}
	}
	return records, nil
}

// checkVerdicts requires a submission naming the same developer as the
// detached signature, plus allow verdicts from Policy.NotaryK distinct
// notaries the policy knows.
func (a *Assessor) checkVerdicts(id Identity, sig Signature, records []Record) error {
	var submission *Submission
	notaries := make(map[[32]byte]bool)
	for _, r := range records {
		switch {
		case r.Submission != nil:
			if r.Submission.Identity.CDHash != id.CDHash {
				return fmt.Errorf("submission is for %x", r.Submission.Identity.CDHash)
			}
			submission = r.Submission
		case r.Verdict != nil:
			v := r.Verdict
			if v.CDHash != id.CDHash || !v.Allow || !a.Policy.HasNotary(v.Notary) {
				continue
			}
			notaries[v.Notary] = true
		case r.Revocation != nil:
			if r.Revocation.CDHash == id.CDHash && a.Policy.HasNotary(r.Revocation.Notary) {
				return fmt.Errorf("ticket carries a revocation by %x", r.Revocation.Notary[:8])
			}
		}
	}
	if submission == nil {
		return errors.New("ticket carries no submission")
	}
	if submission.Developer != sig.Developer {
		return fmt.Errorf("submission is by %x, file is signed by %x", submission.Developer[:8], sig.Developer[:8])
	}
	if len(notaries) < a.Policy.NotaryK {
		return fmt.Errorf("%d of %d required notaries allowed it", len(notaries), a.Policy.NotaryK)
	}
	return nil
}

// checkRevocation fails when a configured notary has revoked the cdhash,
// whether the assessor learned it from the log or from the gossip flood.
func (a *Assessor) checkRevocation(cdhash [32]byte) error {
	if a.Revocations == nil {
		return nil
	}
	r, ok := a.Revocations.Revoked(cdhash)
	if !ok || !a.Policy.HasNotary(r.Notary) {
		return nil
	}
	reason := r.Reason
	if reason == "" {
		reason = "no reason given"
	}
	return fmt.Errorf("revoked by %x: %s", r.Notary[:8], reason)
}
