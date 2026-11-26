package sortitioniroh

import (
	"context"
	"crypto/sha256"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

// An Authority is the single writer of the roster doc: it enrolls endpoints,
// opens epochs, and appends the resulting transcripts and committee draws to a
// tlogiroh log so any epoch can be recomputed later. Its only power over the
// beacon is timing and eligibility; it cannot bias a seed, because it does not
// produce one.
//
// Serve an Authority by registering its blob store and doc store with the
// usual go-iroh protocol handlers. An Authority is safe for concurrent use.
type Authority struct {
	secret   key.SecretKey
	beaconID string

	mu        sync.Mutex
	blobStore *blobs.MemStore
	doc       *docs.MemoryStore
	namespace docs.NamespaceSecret
	author    docs.Author
	entries   map[NodeID]RosterEntry
	epoch     uint64
	log       *tlogiroh.Operator
}

// NewAuthority returns an authority for the beacon named beaconID, writing the
// roster doc under sk's identity and signing the audit log's checkpoints with
// signer. logKey is signer's note verifier key, which the authority publishes
// in the doc so that a reader can check the log it points at. The doc
// namespace and author are derived from sk, so an authority restarted with the
// same key writes the same doc.
func NewAuthority(sk key.SecretKey, beaconID string, signer note.Signer, logKey string) (*Authority, error) {
	if sk.IsZero() || beaconID == "" || logKey == "" {
		return nil, fmt.Errorf("%w: authority key, beacon id, and log key are required", ErrMalformed)
	}
	log, err := tlogiroh.NewOperator(LogOrigin(beaconID), signer)
	if err != nil {
		return nil, fmt.Errorf("sortitioniroh: audit log: %w", err)
	}
	blobStore, err := blobs.NewMemStore()
	if err != nil {
		return nil, fmt.Errorf("sortitioniroh: blob store: %w", err)
	}
	seed := sk.Bytes()
	a := &Authority{
		secret:    sk,
		beaconID:  beaconID,
		blobStore: blobStore,
		doc:       log.Doc(),
		namespace: docs.NewNamespaceSecret(derive("sortitioniroh/roster-namespace/v1", seed[:])),
		author:    docs.NewAuthor(derive("sortitioniroh/roster-author/v1", seed[:])),
		entries:   make(map[NodeID]RosterEntry),
		log:       log,
	}
	a.put(beaconKey, BeaconInfo{
		Version:      Version1,
		Authority:    NewNodeID(a.ID()),
		BeaconID:     beaconID,
		LogNamespace: log.Namespace().Bytes(),
		LogAuthor:    log.Author().Bytes(),
		LogOrigin:    LogOrigin(beaconID),
		LogKey:       logKey,
	}.Canonical())
	return a, nil
}

// LogOrigin returns the tlogiroh origin of a beacon's audit log.
func LogOrigin(beaconID string) string { return "sortitioniroh/" + beaconID }

func derive(domain string, seed []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(domain))
	h.Write(seed)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ID returns the authority's endpoint id.
func (a *Authority) ID() key.EndpointID { return a.secret.Public().EndpointID() }

// BeaconID returns the beacon this authority runs.
func (a *Authority) BeaconID() string { return a.beaconID }

// Enroll adds an endpoint to the roster from epoch since onward, writing its
// signed entry to the doc. Re-enrolling a member is idempotent.
func (a *Authority) Enroll(node NodeID, since uint64) (RosterEntry, error) {
	if _, err := node.EndpointID(); err != nil {
		return RosterEntry{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if old, ok := a.entries[node]; ok {
		return old, nil
	}
	entry := NewRosterEntry(a.secret, node, since)
	a.entries[node] = entry
	a.put(MemberKey(node), entry.Canonical())
	return entry, nil
}

// PutEntry stores a roster entry the authority key already signed, as one
// built by [NewRosterEntry] in another process. It rejects an entry signed by
// any other key.
func (a *Authority) PutEntry(entry RosterEntry) error {
	if entry.Version != Version1 || entry.Weight != 1 {
		return fmt.Errorf("%w: roster entry required field", ErrMalformed)
	}
	if _, err := entry.NodeID.EndpointID(); err != nil {
		return err
	}
	if err := verify(NewNodeID(a.ID()), entry.SigningBytes(), entry.Signature); err != nil {
		return fmt.Errorf("roster entry %s: %w", entry.NodeID[:8], err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.entries[entry.NodeID] = entry
	a.put(MemberKey(entry.NodeID), entry.Canonical())
	return nil
}

// PutEpoch stores an epoch header the authority key already signed, as one
// built by [NewEpochHeader] in another process. It rejects a header signed by
// any other key, one naming another beacon, or one that does not advance the
// epoch.
func (a *Authority) PutEpoch(h EpochHeader) error {
	if h.Version != Version1 || h.Epoch == 0 || h.Deadline == 0 {
		return fmt.Errorf("%w: epoch header required field", ErrMalformed)
	}
	if h.BeaconID != a.beaconID || h.Suite != SuiteECVRF {
		return fmt.Errorf("%w: epoch header names beacon %q suite %q", ErrMalformed, h.BeaconID, h.Suite)
	}
	if err := verify(NewNodeID(a.ID()), h.SigningBytes(), h.Signature); err != nil {
		return fmt.Errorf("epoch %d header: %w", h.Epoch, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if h.Epoch <= a.epoch {
		return fmt.Errorf("%w: epoch %d does not advance past %d", ErrMalformed, h.Epoch, a.epoch)
	}
	a.epoch = h.Epoch
	a.put(EpochKey(h.Epoch), h.Canonical())
	return nil
}

// Epoch returns the highest epoch the authority has opened.
func (a *Authority) Epoch() uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.epoch
}

// Roster returns the enrolled roster.
func (a *Authority) Roster() (Roster, error) {
	a.mu.Lock()
	entries := slices.Collect(maps.Values(a.entries))
	a.mu.Unlock()
	return NewRoster(a.ID(), entries)
}

// OpenEpoch opens the next epoch, to be finalized at deadline. A non-zero
// anchor pins the epoch to an external ordering point: the hash of the latest
// witnessed checkpoint, which no member can predict, so withholding an output
// delays the epoch without steering its seed.
func (a *Authority) OpenEpoch(deadline time.Time, anchor Digest) (EpochHeader, error) {
	roster, err := a.Roster()
	if err != nil {
		return EpochHeader{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.epoch++
	h := NewEpochHeader(a.secret, a.epoch, roster, a.beaconID, deadline, anchor)
	a.put(EpochKey(h.Epoch), h.Canonical())
	return h, nil
}

// Record appends one finished epoch to the audit log and publishes a new
// checkpoint: every member output, the transcript, and every committee draw,
// which together let an auditor recompute the epoch from the log alone.
func (a *Authority) Record(ctx context.Context, t Transcript, outputs []MemberOutput, selections []Selection) error {
	entries := make([][]byte, 0, len(outputs)+1+len(selections))
	for _, out := range outputs {
		entries = append(entries, encodeLogOutput(out))
	}
	entries = append(entries, encodeLogTranscript(t))
	for _, s := range selections {
		entries = append(entries, encodeLogSelection(s))
	}
	for _, entry := range entries {
		if _, err := a.log.Append(ctx, entry); err != nil {
			return fmt.Errorf("sortitioniroh: append audit entry: %w", err)
		}
	}
	if _, err := a.log.Publish(ctx); err != nil {
		return fmt.Errorf("sortitioniroh: publish audit log: %w", err)
	}
	return nil
}

// Log returns the audit log operator, for serving and for announcing
// checkpoints on the log's gossip topic.
func (a *Authority) Log() *tlogiroh.Operator { return a.log }

// Doc returns the roster doc store, for serving with the iroh docs protocol.
func (a *Authority) Doc() *docs.MemoryStore { return a.doc }

// Blobs returns the store holding the roster records, for serving with the
// iroh blobs protocol.
func (a *Authority) Blobs() blobs.Store { return a.blobStore }

// Namespace returns the roster doc namespace.
func (a *Authority) Namespace() docs.NamespaceID { return a.namespace.ID() }

// Author returns the doc author id the authority writes with.
func (a *Authority) Author() docs.AuthorID { return a.author.ID() }

// Ticket returns a read-capability ticket for the roster doc, listing addrs as
// sync peers.
func (a *Authority) Ticket(addrs []netaddr.EndpointAddr) docs.DocTicket {
	return docs.NewTicket(docs.NewReadCapability(a.namespace.ID()), addrs)
}

// Source returns a Source reading directly from the authority's own stores,
// for colocated readers and tests.
func (a *Authority) Source() DocSource {
	return DocSource{
		Doc:       a.doc,
		Namespace: a.namespace.ID(),
		Author:    a.author.ID(),
		Authority: a.ID(),
		Get:       tlogiroh.StoreBlobGetter(a.blobStore),
	}
}

// put writes one record to the doc as a content-addressed blob. It runs with
// a.mu held.
func (a *Authority) put(key string, value []byte) {
	hash, err := a.blobStore.Add(value)
	if err != nil {
		// blobs.MemStore.Add fails only on an unusable store, which
		// NewAuthority has already rejected.
		panic("sortitioniroh: memory blob store: " + err.Error())
	}
	id := docs.NewRecordIdentifier(a.namespace.ID(), a.author.ID(), []byte(key))
	record := docs.NewRecord(hash, uint64(len(value)), uint64(time.Now().UnixMicro()))
	a.doc.Put(docs.NewSignedEntry(docs.NewEntry(id, record), a.namespace, a.author))
}
