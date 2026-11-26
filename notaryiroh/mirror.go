package notaryiroh

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"sync"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/gossip"
	"golang.org/x/mod/sumdb/tlog"
)

// A Mirror is a verified local copy of a notaryiroh log. It advances a
// [tlogiroh.Client]'s head, fetches every entry that head covers, and
// indexes the records by cdhash.
//
// Mirroring the whole log is what lets a Mirror issue tickets: inclusion
// proofs are computed from Merkle hashes the mirror recomputes from the
// entries themselves, and the recomputed tree hash must equal the head the
// client accepted, so a wrong entry cannot survive. Mirroring is also what
// lets an assessor learn revocations by tailing the log. A Mirror is safe
// for concurrent use.
type Mirror struct {
	client *tlogiroh.Client

	mu      sync.Mutex
	entries [][]byte                // raw log entries, by index
	hashes  []tlog.Hash             // Merkle hashes, by tlog.StoredHashIndex
	byHash  map[[32]byte][]int64    // cdhash -> indexes of records about it
	revoked map[[32]byte]Revocation // cdhash -> first known revocation
}

// NewMirror returns a mirror reading through client.
func NewMirror(client *tlogiroh.Client) *Mirror {
	return &Mirror{
		client:  client,
		byHash:  make(map[[32]byte][]int64),
		revoked: make(map[[32]byte]Revocation),
	}
}

// Client returns the client the mirror reads through.
func (m *Mirror) Client() *tlogiroh.Client { return m.client }

// Size returns the number of entries the mirror holds.
func (m *Mirror) Size() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	return int64(len(m.entries))
}

// Sync reads the latest published checkpoint from the log source and
// fetches the entries it adds.
func (m *Mirror) Sync(ctx context.Context) error {
	if _, err := m.client.Sync(ctx); err != nil {
		return err
	}
	return m.fetch(ctx)
}

// Watch consumes checkpoint announcements from the log's gossip topic and
// yields each head the mirror has caught up to. Errors from the underlying
// client, including *tlogiroh.EquivocationError, are yielded as they occur.
// Keeping the doc replica the client reads through in sync is the caller's
// concern, as it is in tlogiroh.
func (m *Mirror) Watch(ctx context.Context, topic *gossip.Topic) iter.Seq2[tlogiroh.Checkpoint, error] {
	return func(yield func(tlogiroh.Checkpoint, error) bool) {
		for cp, err := range m.client.Watch(ctx, topic) {
			if err == nil {
				err = m.fetch(ctx)
			}
			if !yield(cp, err) {
				return
			}
		}
	}
}

// Revoked returns the known revocation for cdhash, if any. It implements
// [RevocationSet].
func (m *Mirror) Revoked(cdhash [32]byte) (Revocation, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.revoked[cdhash]
	return r, ok
}

// AddRevocation records a revocation learned outside the log, such as one
// flooded on the revocation gossip topic. It verifies the signature but not
// log inclusion: a revocation only denies, so an unlogged one can cost
// availability but can never grant trust.
func (m *Mirror) AddRevocation(r Revocation) error {
	if err := r.Verify(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.revoked[r.CDHash]; !ok {
		m.revoked[r.CDHash] = r
	}
	return nil
}

// Entries yields the records the mirror holds from index from onward, in
// log order, paired with their indexes. Entries whose signature does not
// verify are skipped, so tailing the log never surfaces an unsigned claim.
func (m *Mirror) Entries(from int64) iter.Seq2[int64, Record] {
	return func(yield func(int64, Record) bool) {
		for i := from; ; i++ {
			m.mu.Lock()
			if i < 0 || i >= int64(len(m.entries)) {
				m.mu.Unlock()
				return
			}
			data := m.entries[i]
			m.mu.Unlock()
			r, err := ParseRecord(data)
			if err != nil {
				continue
			}
			if !yield(i, r) {
				return
			}
		}
	}
}

// Ticket builds a ticket for cdhash: the developer's submission plus allow
// verdicts from p.NotaryK distinct notaries the policy knows, each with an
// inclusion proof against the mirror's current head. It fails if the log
// does not yet hold enough of them.
func (m *Mirror) Ticket(cdhash [32]byte, p Policy) (*Ticket, error) {
	head, ok := m.client.Head()
	if !ok {
		return nil, tlogiroh.ErrNoCheckpoint
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if head.Tree.N > int64(len(m.entries)) {
		return nil, fmt.Errorf("notaryiroh: mirror holds %d of %d entries", len(m.entries), head.Tree.N)
	}
	var submission int64 = -1
	var verdicts []int64
	seen := make(map[[32]byte]bool)
	for _, i := range m.byHash[cdhash] {
		r, err := ParseRecord(m.entries[i])
		if err != nil {
			continue
		}
		switch {
		case r.Submission != nil && submission < 0:
			submission = i
		case r.Verdict != nil && r.Verdict.Allow && p.HasNotary(r.Verdict.Notary) && !seen[r.Verdict.Notary]:
			seen[r.Verdict.Notary] = true
			verdicts = append(verdicts, i)
		}
	}
	if submission < 0 {
		return nil, fmt.Errorf("notaryiroh: log holds no submission for %x", cdhash)
	}
	if len(verdicts) < p.NotaryK {
		return nil, fmt.Errorf("notaryiroh: %x has %d allow verdicts, policy needs %d", cdhash, len(verdicts), p.NotaryK)
	}
	t := &Ticket{Version: TicketVersion, CDHash: cdhash, Checkpoint: m.client.HeadNote()}
	for _, i := range append([]int64{submission}, verdicts...) {
		proof, err := tlog.ProveRecord(head.Tree.N, i, m.hashReader())
		if err != nil {
			return nil, fmt.Errorf("notaryiroh: prove entry %d: %w", i, err)
		}
		t.Entries = append(t.Entries, TicketEntry{Index: i, Record: m.entries[i], Proof: proof})
	}
	return t, nil
}

// fetch reads every entry the client's head covers that the mirror does not
// hold yet, verifying each inclusion proof through the client and checking
// that the recomputed tree hash matches the head.
func (m *Mirror) fetch(ctx context.Context) error {
	head, ok := m.client.Head()
	if !ok {
		return tlogiroh.ErrNoCheckpoint
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := int64(len(m.entries)); i < head.Tree.N; i++ {
		data, err := m.client.Entry(ctx, i)
		if err != nil {
			return err
		}
		hashes, err := tlog.StoredHashes(i, data, m.hashReader())
		if err != nil {
			return fmt.Errorf("notaryiroh: hash entry %d: %w", i, err)
		}
		m.entries = append(m.entries, data)
		m.hashes = append(m.hashes, hashes...)
		m.index(i, data)
	}
	root, err := tlog.TreeHash(head.Tree.N, m.hashReader())
	if err != nil {
		return fmt.Errorf("notaryiroh: recompute tree hash: %w", err)
	}
	if root != head.Tree.Hash {
		return errors.New("notaryiroh: mirrored entries do not hash to the accepted head")
	}
	return nil
}

// index files the entry at i under the cdhash it is about and caches any
// revocation it carries. Entries that do not parse or verify stay in the
// mirror, because the tree covers them, but are indexed under nothing.
// It runs with m.mu held.
func (m *Mirror) index(i int64, data []byte) {
	r, err := ParseRecord(data)
	if err != nil {
		return
	}
	cdhash := r.CDHash()
	m.byHash[cdhash] = append(m.byHash[cdhash], i)
	if r.Revocation != nil {
		if _, ok := m.revoked[cdhash]; !ok {
			m.revoked[cdhash] = *r.Revocation
		}
	}
}

// hashReader reads the mirror's recomputed Merkle hashes. It runs with
// m.mu held.
func (m *Mirror) hashReader() tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		hashes := make([]tlog.Hash, len(indexes))
		for i, index := range indexes {
			if index < 0 || index >= int64(len(m.hashes)) {
				return nil, fmt.Errorf("notaryiroh: stored hash index %d out of range", index)
			}
			hashes[i] = m.hashes[index]
		}
		return hashes, nil
	})
}
