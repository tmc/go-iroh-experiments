package sortitioniroh

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/key"
)

// A Roster is the set of endpoints eligible to take part in a beacon, as
// enrolled by one roster authority. It is immutable: enrolling or removing an
// endpoint yields a different roster with a different digest, and a roster
// digest is part of every record, so a roster change is a new epoch.
//
// The zero Roster is not usable; construct one with NewRoster.
type Roster struct {
	authority key.EndpointID
	entries   []RosterEntry // sorted by NodeID
	digest    Digest
}

// NewRoster returns the roster of entries enrolled by authority. Every entry
// must carry authority's signature, and no endpoint may appear twice. Entries
// are copied and sorted.
func NewRoster(authority key.EndpointID, entries []RosterEntry) (Roster, error) {
	if authority.IsZero() {
		return Roster{}, fmt.Errorf("%w: roster authority", ErrMalformed)
	}
	sorted := slices.Clone(entries)
	slices.SortFunc(sorted, func(a, b RosterEntry) int { return strings.Compare(string(a.NodeID), string(b.NodeID)) })
	e := encoder{}
	e.string(authority.String())
	e.u32(uint32(len(sorted)))
	for i, entry := range sorted {
		if entry.Version != Version1 || entry.NodeID == "" || entry.Weight != 1 {
			return Roster{}, fmt.Errorf("%w: roster entry required field", ErrMalformed)
		}
		if i > 0 && sorted[i-1].NodeID == entry.NodeID {
			return Roster{}, fmt.Errorf("%w: duplicate roster member %s", ErrMalformed, entry.NodeID[:8])
		}
		if _, err := entry.NodeID.EndpointID(); err != nil {
			return Roster{}, err
		}
		if err := verify(NewNodeID(authority), entry.SigningBytes(), entry.Signature); err != nil {
			return Roster{}, fmt.Errorf("roster entry %s: %w", entry.NodeID[:8], err)
		}
		e.digest(entry.Digest())
	}
	if len(sorted) == 0 {
		return Roster{}, fmt.Errorf("%w: empty roster", ErrMalformed)
	}
	return Roster{authority: authority, entries: sorted, digest: domain(rosterDomain, e.b)}, nil
}

// Authority returns the endpoint whose signature enrolls members.
func (r Roster) Authority() key.EndpointID { return r.authority }

// Digest returns the canonical digest of the sorted member set.
func (r Roster) Digest() Digest { return r.digest }

// Members returns the enrolled node ids in canonical order.
func (r Roster) Members() []NodeID {
	out := make([]NodeID, len(r.entries))
	for i, entry := range r.entries {
		out[i] = entry.NodeID
	}
	return out
}

// Len returns the number of enrolled members.
func (r Roster) Len() int { return len(r.entries) }

// Contains reports whether node is enrolled.
func (r Roster) Contains(node NodeID) bool {
	_, ok := r.Entry(node)
	return ok
}

// Entry returns node's roster entry.
func (r Roster) Entry(node NodeID) (RosterEntry, bool) {
	i, ok := slices.BinarySearchFunc(r.entries, node, func(e RosterEntry, n NodeID) int {
		return strings.Compare(string(e.NodeID), string(n))
	})
	if !ok {
		return RosterEntry{}, false
	}
	return r.entries[i], true
}

// NewRosterEntry returns the entry enrolling node from epoch since onward,
// signed by the roster authority's endpoint key.
func NewRosterEntry(authority key.SecretKey, node NodeID, since uint64) RosterEntry {
	entry := RosterEntry{Version: Version1, NodeID: node, Weight: 1, Since: since}
	entry.Signature = sign(authority, entry.SigningBytes())
	return entry
}

// NewEpochHeader returns the header opening one epoch of roster, signed by the
// roster authority's endpoint key. A non-zero anchor makes the epoch's
// transcripts version 2 and mixes the anchor into their seed.
func NewEpochHeader(authority key.SecretKey, epoch uint64, roster Roster, beaconID string, deadline time.Time, anchor Digest) EpochHeader {
	h := EpochHeader{
		Version:      Version1,
		Epoch:        epoch,
		RosterDigest: roster.Digest(),
		BeaconID:     beaconID,
		Suite:        SuiteECVRF,
		Deadline:     uint64(deadline.UnixMicro()),
		Anchor:       anchor,
	}
	h.Signature = sign(authority, h.SigningBytes())
	return h
}

// A Source provides the roster and epoch headers a node runs against. A node
// reads them once per epoch, so an implementation may cache.
type Source interface {
	// Roster returns the current roster.
	Roster(ctx context.Context) (Roster, error)
	// Epoch returns the header opening the given epoch. It returns an error
	// wrapping ErrNoEpoch when the authority has not opened it yet.
	Epoch(ctx context.Context, epoch uint64) (EpochHeader, error)
	// LatestEpoch returns the highest epoch the authority has opened.
	LatestEpoch(ctx context.Context) (EpochHeader, error)
}

// ErrNoEpoch reports an epoch the roster authority has not opened.
var ErrNoEpoch = fmt.Errorf("sortitioniroh: no such epoch")

// Doc keys. Keys are prefix-free: iroh-docs inserts delete older entries whose
// keys extend the new key, so no key may be a prefix of another. The trailing
// element of each key form supplies the needed suffix.
const (
	beaconKey       = "beacon/b"
	memberKeyPrefix = "member/"
	epochKeyPrefix  = "epoch/"
)

// MemberKey returns the doc key holding node's roster entry.
func MemberKey(node NodeID) string { return memberKeyPrefix + string(node) + "/m" }

// EpochKey returns the doc key holding an epoch header. The epoch is
// zero padded so that doc keys sort in epoch order.
func EpochKey(epoch uint64) string { return fmt.Sprintf("%s%020d/e", epochKeyPrefix, epoch) }

// A DocSource reads a roster from a replica of the authority's iroh doc.
// Keeping the replica fresh (docs.Sync and friends) is the caller's concern,
// as it is in tlogiroh.
type DocSource struct {
	Doc       *docs.MemoryStore   // synced replica of the roster doc
	Namespace docs.NamespaceID    // the roster namespace
	Author    docs.AuthorID       // the authority's doc author id
	Authority key.EndpointID      // the authority's endpoint key
	Get       tlogiroh.BlobGetter // fetches record blobs
}

// value fetches the record stored under key.
func (s DocSource) value(ctx context.Context, key string) ([]byte, error) {
	entry, ok := s.Doc.GetExact(s.Namespace, s.Author, []byte(key), false)
	if !ok {
		return nil, fmt.Errorf("sortitioniroh: no doc entry for %q", key)
	}
	data, err := s.Get(ctx, entry.Entry.Record.Hash)
	if err != nil {
		return nil, err
	}
	if uint64(len(data)) != entry.Entry.Record.Len {
		return nil, fmt.Errorf("sortitioniroh: blob for %q is %d bytes, doc records %d", key, len(data), entry.Entry.Record.Len)
	}
	return data, nil
}

// Info returns the beacon description the authority wrote in the doc. The doc
// is single writer, so the ticket that names the namespace is what vouches for
// it; unlike the other records it carries no separate signature.
func (s DocSource) Info(ctx context.Context) (BeaconInfo, error) {
	data, err := s.value(ctx, beaconKey)
	if err != nil {
		return BeaconInfo{}, err
	}
	return ParseBeaconInfo(data)
}

// Roster implements [Source].
func (s DocSource) Roster(ctx context.Context) (Roster, error) {
	var entries []RosterEntry
	for _, key := range s.keys(memberKeyPrefix) {
		data, err := s.value(ctx, key)
		if err != nil {
			return Roster{}, err
		}
		entry, err := ParseRosterEntry(data)
		if err != nil {
			return Roster{}, err
		}
		if MemberKey(entry.NodeID) != key {
			return Roster{}, fmt.Errorf("%w: roster entry under key %q names %s", ErrMalformed, key, entry.NodeID[:8])
		}
		entries = append(entries, entry)
	}
	return NewRoster(s.Authority, entries)
}

// Epoch implements [Source].
func (s DocSource) Epoch(ctx context.Context, epoch uint64) (EpochHeader, error) {
	data, err := s.value(ctx, EpochKey(epoch))
	if err != nil {
		return EpochHeader{}, fmt.Errorf("%w: epoch %d: %v", ErrNoEpoch, epoch, err)
	}
	return s.header(data, epoch)
}

// LatestEpoch implements [Source].
func (s DocSource) LatestEpoch(ctx context.Context) (EpochHeader, error) {
	keys := s.keys(epochKeyPrefix)
	if len(keys) == 0 {
		return EpochHeader{}, fmt.Errorf("%w: roster doc holds no epoch", ErrNoEpoch)
	}
	data, err := s.value(ctx, keys[len(keys)-1])
	if err != nil {
		return EpochHeader{}, err
	}
	return s.header(data, 0)
}

// header parses and authenticates an epoch header. A non-zero epoch must match.
func (s DocSource) header(data []byte, epoch uint64) (EpochHeader, error) {
	h, err := ParseEpochHeader(data)
	if err != nil {
		return EpochHeader{}, err
	}
	if epoch != 0 && h.Epoch != epoch {
		return EpochHeader{}, fmt.Errorf("%w: epoch header names epoch %d, want %d", ErrMalformed, h.Epoch, epoch)
	}
	if err := verify(NewNodeID(s.Authority), h.SigningBytes(), h.Signature); err != nil {
		return EpochHeader{}, fmt.Errorf("epoch %d header: %w", h.Epoch, err)
	}
	return h, nil
}

// keys returns the authority's doc keys with the given prefix, sorted.
func (s DocSource) keys(prefix string) []string {
	var out []string
	for _, entry := range s.Doc.Entries() {
		if entry.Entry.Namespace() != s.Namespace || entry.Entry.Author() != s.Author {
			continue
		}
		if k := string(entry.Entry.Key()); strings.HasPrefix(k, prefix) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}
