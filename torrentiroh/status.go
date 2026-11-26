package torrentiroh

import (
	"context"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh/blobs"
)

// tagPrefix begins every tag this package owns. Everything under it is derived
// from a manifest hash, so local retention state needs no sidecar file and a
// restart rediscovers it from the store alone.
const tagPrefix = "torrent/"

// tagKind is the second path element of a tag name.
type tagKind string

const (
	tagManifest   tagKind = "manifest"
	tagPiece      tagKind = "piece"
	tagFile       tagKind = "file"
	tagCollection tagKind = "collection"
	tagPin        tagKind = "pin"
	tagServed     tagKind = "served"
)

func tagName(manifest blobs.Hash, kind tagKind, rest string) string {
	name := tagPrefix + hex.EncodeToString(manifest[:]) + "/" + string(kind)
	if rest != "" {
		name += "/" + rest
	}
	return name
}

// parseTagName splits one of this package's tag names. It reports ok false for
// any other tag, including tags another package happens to own.
func parseTagName(name string) (blobs.Hash, tagKind, string, bool) {
	rest, ok := strings.CutPrefix(name, tagPrefix)
	if !ok {
		return blobs.Hash{}, "", "", false
	}
	hexHash, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return blobs.Hash{}, "", "", false
	}
	raw, err := hex.DecodeString(hexHash)
	if err != nil || len(raw) != blobs.HashSize {
		return blobs.Hash{}, "", "", false
	}
	kind, tail, _ := strings.Cut(rest, "/")
	switch tagKind(kind) {
	case tagManifest, tagPiece, tagFile, tagCollection, tagPin, tagServed:
	default:
		return blobs.Hash{}, "", "", false
	}
	return blobs.HashFromBytes([blobs.HashSize]byte(raw)), tagKind(kind), tail, true
}

// A PinKind is why local content is retained.
type PinKind string

const (
	// PinActive is held by a download in progress.
	PinActive PinKind = "active"
	// PinSeed is held by an explicit seed until it is stopped or its byte
	// quota reclaims it.
	PinSeed PinKind = "seed"
	// PinUntil is held until a deadline.
	PinUntil PinKind = "until"
)

// A Pin is one reason a torrent's blobs are retained.
type Pin struct {
	Kind     PinKind
	Deadline time.Time // zero unless Kind is PinUntil
}

func (p Pin) tag() string {
	if p.Kind == PinUntil {
		return string(PinUntil) + "-" + strconv.FormatInt(p.Deadline.Unix(), 10)
	}
	return string(p.Kind)
}

func parsePin(tail string) (Pin, bool) {
	switch tail {
	case string(PinActive):
		return Pin{Kind: PinActive}, true
	case string(PinSeed):
		return Pin{Kind: PinSeed}, true
	}
	sec, ok := strings.CutPrefix(tail, string(PinUntil)+"-")
	if !ok {
		return Pin{}, false
	}
	unix, err := strconv.ParseInt(sec, 10, 64)
	if err != nil {
		return Pin{}, false
	}
	return Pin{Kind: PinUntil, Deadline: time.Unix(unix, 0)}, true
}

// Pin retains a torrent's manifest and pieces. A PinUntil pin needs a
// deadline; the other kinds ignore it. Pinning is a local decision: nothing a
// tracker or peer sends reaches this function.
func (c *Client) Pin(manifest blobs.Hash, kind PinKind, deadline time.Time) error {
	p := Pin{Kind: kind, Deadline: deadline}
	switch kind {
	case PinActive, PinSeed:
	case PinUntil:
		if deadline.IsZero() {
			return fmt.Errorf("torrentiroh: pin %q needs a deadline", kind)
		}
	default:
		return fmt.Errorf("torrentiroh: unknown pin kind %q", kind)
	}
	return c.store.SetTag(tagName(manifest, tagPin, p.tag()), blobs.RawHash(manifest))
}

// Unpin drops every pin of the given kind. Dropping the last pin does not
// delete anything by itself; see [Client.Collect].
func (c *Client) Unpin(manifest blobs.Hash, kind PinKind) error {
	pins, err := c.pinTags(manifest)
	if err != nil {
		return err
	}
	for tail, pin := range pins {
		if pin.Kind != kind {
			continue
		}
		if _, err := c.store.DeleteTag(tagName(manifest, tagPin, tail)); err != nil {
			return err
		}
	}
	return nil
}

// pinTags returns the pins of one torrent keyed by their tag tail.
func (c *Client) pinTags(manifest blobs.Hash) (map[string]Pin, error) {
	tags, err := c.store.Tags()
	if err != nil {
		return nil, fmt.Errorf("torrentiroh: list tags: %w", err)
	}
	out := make(map[string]Pin)
	for _, tag := range tags {
		id, kind, tail, ok := parseTagName(tag.Name)
		if !ok || kind != tagPin || id != manifest {
			continue
		}
		if p, ok := parsePin(tail); ok {
			out[tail] = p
		}
	}
	return out, nil
}

// Pins returns the pins retaining a torrent, sorted by kind then deadline.
func (c *Client) Pins(manifest blobs.Hash) ([]Pin, error) {
	byTag, err := c.pinTags(manifest)
	if err != nil {
		return nil, err
	}
	pins := make([]Pin, 0, len(byTag))
	for _, p := range byTag {
		pins = append(pins, p)
	}
	slices.SortFunc(pins, func(a, b Pin) int {
		if a.Kind != b.Kind {
			return strings.Compare(string(a.Kind), string(b.Kind))
		}
		return a.Deadline.Compare(b.Deadline)
	})
	return pins, nil
}

// A Status is the local view of one torrent. It is derived entirely from the
// local store: [Client.Status] dials no tracker and no peer, so it reports
// what this machine holds and never what the network says.
type Status struct {
	Manifest   blobs.Hash
	Known      bool // the manifest is present locally
	PieceCount int
	Have       int    // verified pieces held
	HaveBytes  uint64 // bytes of those pieces
	TotalSize  uint64
	Complete   bool
	Pins       []Pin
	LastServed time.Time // zero if never served from this store
}

// Status reports the local state of one torrent. It takes no context because
// it is deliberately local-only.
func (c *Client) Status(manifest blobs.Hash) (Status, error) {
	st := Status{Manifest: manifest}
	m, ok := c.Manifest(manifest)
	if !ok {
		return st, nil
	}
	bits, err := c.localBits(context.Background(), m)
	if err != nil {
		return Status{}, err
	}
	st.Known = true
	st.TotalSize = m.TotalSize
	refs := m.Pieces()
	st.PieceCount = len(refs)
	for i, ref := range refs {
		if bits.Has(i) {
			st.Have++
			st.HaveBytes += ref.Length
		}
	}
	st.Complete = st.Have == st.PieceCount
	if st.Pins, err = c.Pins(manifest); err != nil {
		return Status{}, err
	}
	if st.LastServed, err = c.lastServed(manifest); err != nil {
		return Status{}, err
	}
	return st, nil
}

// markServed records that this store answered for manifest, which orders
// quota reclamation. The resolution is one minute: a busy seed does not
// rewrite a tag per request.
func (c *Client) markServed(manifest blobs.Hash, now time.Time) error {
	prev, err := c.lastServed(manifest)
	if err != nil {
		return err
	}
	if !prev.IsZero() && now.Sub(prev) < time.Minute {
		return nil
	}
	if !prev.IsZero() {
		if _, err := c.store.DeleteTag(tagName(manifest, tagServed, strconv.FormatInt(prev.Unix(), 10))); err != nil {
			return err
		}
	}
	return c.store.SetTag(tagName(manifest, tagServed, strconv.FormatInt(now.Unix(), 10)), blobs.RawHash(manifest))
}

// lastServed returns the most recent recorded service time for manifest.
func (c *Client) lastServed(manifest blobs.Hash) (time.Time, error) {
	tags, err := c.store.Tags()
	if err != nil {
		return time.Time{}, fmt.Errorf("torrentiroh: list tags: %w", err)
	}
	var out time.Time
	for _, tag := range tags {
		id, kind, tail, ok := parseTagName(tag.Name)
		if !ok || kind != tagServed || id != manifest {
			continue
		}
		unix, err := strconv.ParseInt(tail, 10, 64)
		if err != nil {
			continue
		}
		if t := time.Unix(unix, 0); t.After(out) {
			out = t
		}
	}
	return out, nil
}

// tagContent names every blob of m so the store's collector keeps them.
func (c *Client) tagContent(ctx context.Context, manifest blobs.Hash, m Manifest) error {
	if err := c.store.SetTag(tagName(manifest, tagCollection, ""), blobs.HashSeqHash(m.CollectionRoot)); err != nil {
		return err
	}
	for i, ref := range m.Pieces() {
		st, err := c.store.BlobStatus(ctx, ref.Hash)
		if err != nil {
			return err
		}
		if !st.IsComplete() {
			continue
		}
		if err := c.tagPiece(manifest, i, ref.Hash); err != nil {
			return err
		}
	}
	for i, f := range m.Files {
		st, err := c.store.BlobStatus(ctx, f.Hash)
		if err != nil {
			return err
		}
		if !st.IsComplete() {
			continue
		}
		if err := c.store.SetTag(tagName(manifest, tagFile, fmt.Sprintf("%08x", i)), blobs.RawHash(f.Hash)); err != nil {
			return err
		}
	}
	return nil
}

func (c *Client) tagPiece(manifest blobs.Hash, index int, hash blobs.Hash) error {
	return c.store.SetTag(tagName(manifest, tagPiece, fmt.Sprintf("%08x", index)), blobs.RawHash(hash))
}

// CollectOptions bounds one garbage-collection sweep.
type CollectOptions struct {
	// Now is the time expiry is judged against. The zero value means the
	// current time.
	Now time.Time

	// SeedQuotaBytes, when positive, is the total size of torrents retained
	// only by a seed pin. Seeds over the quota are released
	// least-recently-served first. Active downloads and deadline pins are
	// never released by a quota.
	SeedQuotaBytes uint64
}

// A Collected reports what one sweep released.
type Collected struct {
	ExpiredPins int
	Released    []blobs.Hash // torrents whose tags were dropped
	DeletedRaw  int          // blobs the underlying store then deleted
}

// Collect releases retention that has expired and, under a seed quota, the
// least recently served seeds over that quota. It then asks the store to
// collect blobs no tag names any more, when the store can.
//
// Only local state decides what is released. An expired tracker announcement
// grants no retention, and no message from a tracker or a peer can create a
// pin or prevent one from expiring.
func (c *Client) Collect(ctx context.Context, opts CollectOptions) (Collected, error) {
	now := opts.Now
	if now.IsZero() {
		now = time.Now()
	}
	var out Collected

	known := make([]blobs.Hash, 0, len(c.torrents))
	c.mu.Lock()
	for id := range c.torrents {
		known = append(known, id)
	}
	c.mu.Unlock()
	slices.SortFunc(known, func(a, b blobs.Hash) int { return strings.Compare(a.String(), b.String()) })

	// A seed candidate is retained only by seed pins, so a quota may release
	// it; anything with an active or unexpired deadline pin is not a
	// candidate at all.
	type candidate struct {
		id     blobs.Hash
		served time.Time
		bytes  uint64
	}
	var (
		seeds     []candidate
		seedBytes uint64
	)
	for _, id := range known {
		pins, err := c.pinTags(id)
		if err != nil {
			return Collected{}, err
		}
		live := 0
		seedOnly := true
		for tail, p := range pins {
			if p.Kind == PinUntil && !p.Deadline.After(now) {
				if _, err := c.store.DeleteTag(tagName(id, tagPin, tail)); err != nil {
					return Collected{}, err
				}
				out.ExpiredPins++
				continue
			}
			live++
			if p.Kind != PinSeed {
				seedOnly = false
			}
		}
		if live == 0 {
			if err := c.release(id); err != nil {
				return Collected{}, err
			}
			out.Released = append(out.Released, id)
			continue
		}
		if seedOnly && opts.SeedQuotaBytes > 0 {
			st, err := c.Status(id)
			if err != nil {
				return Collected{}, err
			}
			served, err := c.lastServed(id)
			if err != nil {
				return Collected{}, err
			}
			seeds = append(seeds, candidate{id: id, served: served, bytes: st.HaveBytes})
			seedBytes += st.HaveBytes
		}
	}
	if opts.SeedQuotaBytes > 0 && seedBytes > opts.SeedQuotaBytes {
		slices.SortFunc(seeds, func(a, b candidate) int {
			if !a.served.Equal(b.served) {
				return a.served.Compare(b.served)
			}
			return strings.Compare(a.id.String(), b.id.String())
		})
		for _, cand := range seeds {
			if seedBytes <= opts.SeedQuotaBytes {
				break
			}
			if err := c.release(cand.id); err != nil {
				return Collected{}, err
			}
			out.Released = append(out.Released, cand.id)
			seedBytes -= cand.bytes
		}
	}
	if gc, ok := c.store.(interface {
		GC(context.Context) (blobs.GCResult, error)
	}); ok {
		res, err := gc.GC(ctx)
		if err != nil {
			return Collected{}, fmt.Errorf("torrentiroh: collect: %w", err)
		}
		out.DeletedRaw = res.Deleted
	}
	return out, nil
}

// release drops every tag of one torrent and forgets it, so the store's
// collector may reclaim its blobs.
func (c *Client) release(manifest blobs.Hash) error {
	tags, err := c.store.Tags()
	if err != nil {
		return fmt.Errorf("torrentiroh: list tags: %w", err)
	}
	for _, tag := range tags {
		id, _, _, ok := parseTagName(tag.Name)
		if !ok || id != manifest {
			continue
		}
		if _, err := c.store.DeleteTag(tag.Name); err != nil {
			return err
		}
	}
	c.mu.Lock()
	delete(c.torrents, manifest)
	c.mu.Unlock()
	return nil
}
