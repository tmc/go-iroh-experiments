package sigstoreiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/gossip"
	"golang.org/x/mod/sumdb/note"
)

// A Log identifies a C2SP tlog-tiles log: the origin line its checkpoints
// carry, the key that signs them, and the HTTP read base to ingest from.
// The zero Log is not usable; every field but Base is required.
type Log struct {
	// Origin is the checkpoint origin line, conventionally the
	// scheme-less URL prefix of the log.
	Origin string

	// Base is the HTTP read base to fetch resources from, such as
	// "https://log2025-1.rekor.sigstore.dev/". It is empty for a mirror
	// that ingests from peers only.
	Base string

	// Verifier verifies the log's checkpoint signature.
	Verifier note.Verifier
}

// check reports whether l is usable.
func (l Log) check() error {
	if l.Origin == "" || strings.Contains(l.Origin, "\n") {
		return fmt.Errorf("sigstoreiroh: invalid log origin %q", l.Origin)
	}
	if l.Verifier == nil {
		return errors.New("sigstoreiroh: nil log verifier")
	}
	return nil
}

// Topic returns the gossip topic mirrors, witnesses, and gateways of the
// log meet on. It is [tlogiroh.TopicID] of the origin, so a log is served
// by one topic whichever experiment reaches it.
func (l Log) Topic() gossip.TopicID { return tlogiroh.TopicID(l.Origin) }

// ErrStale reports a checkpoint whose newest witness cosignature is older
// than the policy's MaxAge.
var ErrStale = errors.New("sigstoreiroh: checkpoint is not fresh")

// A Policy states what makes a signed checkpoint acceptable: it must name
// the log's origin, carry the log signature, and carry timestamped
// cosignature/v1 signatures from at least K of the known witnesses, the
// newest of which is at most MaxAge old.
//
// The zero Policy is not usable; construct one with NewPolicy.
type Policy struct {
	log       Log
	witnesses []note.Verifier
	k         int
	maxAge    time.Duration

	// Now returns the current time for freshness checks. A nil Now uses
	// [time.Now].
	Now func() time.Time
}

// NewPolicy returns a policy for log requiring cosignatures from at least k
// of witnesses, the newest no older than maxAge. A zero maxAge accepts any
// timestamp, which is what a mirror of a log with no witnesses must do.
func NewPolicy(log Log, witnesses []note.Verifier, k int, maxAge time.Duration) (*Policy, error) {
	if err := log.check(); err != nil {
		return nil, err
	}
	if k < 0 || k > len(witnesses) {
		return nil, fmt.Errorf("sigstoreiroh: witness threshold %d out of range for %d witnesses", k, len(witnesses))
	}
	if maxAge < 0 {
		return nil, fmt.Errorf("sigstoreiroh: negative maximum age %v", maxAge)
	}
	seen := map[nameHash]bool{{log.Verifier.Name(), log.Verifier.KeyHash()}: true}
	for _, w := range witnesses {
		if w == nil {
			return nil, errors.New("sigstoreiroh: nil witness verifier")
		}
		id := nameHash{w.Name(), w.KeyHash()}
		if seen[id] {
			return nil, fmt.Errorf("sigstoreiroh: duplicate verifier key %s", w.Name())
		}
		seen[id] = true
	}
	return &Policy{log: log, witnesses: witnesses, k: k, maxAge: maxAge}, nil
}

// Log returns the log the policy is for.
func (p *Policy) Log() Log { return p.log }

// Witnesses returns the witness verifiers the policy knows.
func (p *Policy) Witnesses() []note.Verifier { return p.witnesses }

// Open verifies a signed checkpoint note against the policy and returns the
// checkpoint and the witness cosignatures it carries. It reports
// [tlogiroh.ErrOriginMismatch], [tlogiroh.ErrWitnessThreshold], or
// [ErrStale] on policy failure.
func (p *Policy) Open(msg []byte) (tlogiroh.Checkpoint, []Cosignature, error) {
	if p == nil || p.log.Verifier == nil {
		return tlogiroh.Checkpoint{}, nil, errors.New("sigstoreiroh: zero policy")
	}
	verifiers := append([]note.Verifier{p.log.Verifier}, p.witnesses...)
	n, err := note.Open(msg, note.VerifierList(verifiers...))
	if err != nil {
		return tlogiroh.Checkpoint{}, nil, fmt.Errorf("sigstoreiroh: open checkpoint: %w", err)
	}
	cp, err := ParseCheckpoint([]byte(n.Text))
	if err != nil {
		return tlogiroh.Checkpoint{}, nil, err
	}
	if cp.Origin != p.log.Origin {
		return tlogiroh.Checkpoint{}, nil, fmt.Errorf("%w: checkpoint names %q, policy expects %q", tlogiroh.ErrOriginMismatch, cp.Origin, p.log.Origin)
	}
	signedByLog := false
	for _, sig := range n.Sigs {
		if sig.Name == p.log.Verifier.Name() && sig.Hash == p.log.Verifier.KeyHash() {
			signedByLog = true
		}
	}
	if !signedByLog {
		return tlogiroh.Checkpoint{}, nil, fmt.Errorf("sigstoreiroh: checkpoint missing log signature by %q", p.log.Verifier.Name())
	}
	cosigs, err := cosignaturesOf(n, p.witnesses)
	if err != nil {
		return tlogiroh.Checkpoint{}, nil, err
	}
	if len(cosigs) < p.k {
		return tlogiroh.Checkpoint{}, nil, fmt.Errorf("%w: have %d, need %d", tlogiroh.ErrWitnessThreshold, len(cosigs), p.k)
	}
	if err := p.fresh(cosigs); err != nil {
		return tlogiroh.Checkpoint{}, nil, err
	}
	return cp, cosigs, nil
}

// fresh reports whether the newest cosignature is within the policy window.
func (p *Policy) fresh(cosigs []Cosignature) error {
	if p.maxAge == 0 {
		return nil
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	var newest time.Time
	for _, c := range cosigs {
		if c.Time.After(newest) {
			newest = c.Time
		}
	}
	if newest.IsZero() {
		return fmt.Errorf("%w: no witness cosignature", ErrStale)
	}
	if age := now().Sub(newest); age > p.maxAge {
		return fmt.Errorf("%w: newest cosignature is %v old, limit %v", ErrStale, age.Round(time.Second), p.maxAge)
	}
	return nil
}

// ParseCheckpoint parses the text of a tlog-checkpoint note: an origin
// line, a decimal tree size, a base64 root hash, and any number of
// extension lines, which are kept out of the returned checkpoint but
// remain part of the signed text.
func ParseCheckpoint(text []byte) (tlogiroh.Checkpoint, error) {
	head := text
	if i := indexNthLine(text, 3); i >= 0 {
		head = text[:i]
	}
	return tlogiroh.ParseCheckpoint(head)
}

// indexNthLine returns the offset just past the nth newline in b, or -1 if
// b has fewer than n lines.
func indexNthLine(b []byte, n int) int {
	off := 0
	for range n {
		i := bytes.IndexByte(b[off:], '\n')
		if i < 0 {
			return -1
		}
		off += i + 1
	}
	return off
}

// A Fetcher reads tlog-tiles resources by path: "checkpoint",
// "tile/0/000", "tile/entries/000.p/17". Paths have no leading slash.
type Fetcher interface {
	Fetch(ctx context.Context, path string) ([]byte, error)
}

// ErrNotFound reports a resource a fetcher does not hold.
var ErrNotFound = errors.New("sigstoreiroh: resource not found")

// An HTTPFetcher reads a log over its HTTP read API.
type HTTPFetcher struct {
	Base   string       // read base URL, with or without a trailing slash
	Client *http.Client // nil uses http.DefaultClient
}

// Fetch implements [Fetcher].
func (f HTTPFetcher) Fetch(ctx context.Context, path string) ([]byte, error) {
	if f.Base == "" {
		return nil, fmt.Errorf("%w: %s: no read base", ErrNotFound, path)
	}
	url := strings.TrimSuffix(f.Base, "/") + "/" + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: request %s: %w", url, err)
	}
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: fetch %s: %w", url, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: read %s: %w", url, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%w: %s", ErrNotFound, url)
	}
	return nil, fmt.Errorf("sigstoreiroh: fetch %s: status %d", url, resp.StatusCode)
}

// RekorLog returns the [Log] for Sigstore's Rekor v2 transparency log, with
// the origin, read base, and verifier key embedded in keys.go.
func RekorLog() (Log, error) {
	v, err := NewVerifier(RekorKey)
	if err != nil {
		return Log{}, err
	}
	return Log{Origin: RekorOrigin, Base: RekorBase, Verifier: v}, nil
}

// RekorWitnesses returns verifiers for the witnesses known to cosign
// Rekor's checkpoints, from the keys embedded in keys.go.
func RekorWitnesses() ([]note.Verifier, error) {
	witnesses := make([]note.Verifier, 0, len(RekorWitnessKeys))
	for _, vkey := range RekorWitnessKeys {
		v, err := NewVerifier(vkey)
		if err != nil {
			return nil, err
		}
		witnesses = append(witnesses, v)
	}
	return witnesses, nil
}
