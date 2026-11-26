package sigstoreiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

// A Mirror holds a verified copy of a tlog-tiles log as iroh blobs and
// derives the manifest that indexes them. It stores no byte it has not
// verified: hash tiles are checked against the accepted checkpoint with
// [tlog.TileHashReader], and an entry bundle is accepted only when the leaf
// hashes of its entries equal the verified level-0 tile.
//
// A Mirror is safe for concurrent use.
type Mirror struct {
	policy *Policy
	store  blobs.Store
	sink   blobs.Sink

	mu      sync.Mutex
	headMsg []byte
	head    tlogiroh.Checkpoint
	cosigs  []Cosignature
	entries []blobs.Hash
	hashes  [][]blobs.Hash
	buckets []blobs.Hash
	pending buckets
	root    blobs.Hash
}

// NewMirror returns an empty mirror of the policy's log, storing blobs in
// store, which must accept new blobs.
func NewMirror(policy *Policy, store blobs.Store) (*Mirror, error) {
	if policy == nil || policy.log.Verifier == nil {
		return nil, errors.New("sigstoreiroh: nil policy")
	}
	sink, ok := store.(blobs.Sink)
	if !ok {
		return nil, errors.New("sigstoreiroh: blob store does not accept new blobs")
	}
	m := &Mirror{policy: policy, store: store, sink: sink, pending: make(buckets)}
	m.buckets = make([]blobs.Hash, BucketCount)
	for i := range m.buckets {
		m.buckets[i] = blobs.EmptyHash
	}
	return m, nil
}

// Log returns the log the mirror serves.
func (m *Mirror) Log() Log { return m.policy.log }

// Blobs returns the mirror's blob store, for serving with the iroh blobs
// protocol.
func (m *Mirror) Blobs() blobs.Store { return m.store }

// Head returns the accepted checkpoint and its signed note, or
// [tlogiroh.ErrNoCheckpoint] before the first successful ingest.
func (m *Mirror) Head() (tlogiroh.Checkpoint, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg == nil {
		return tlogiroh.Checkpoint{}, nil, tlogiroh.ErrNoCheckpoint
	}
	return m.head, bytes.Clone(m.headMsg), nil
}

// A Status is what a mirror reports about its head: the tree it serves, the
// manifest root it derived for that tree, and the witness cosignatures that
// make the head fresh.
type Status struct {
	Origin    string
	Size      int64
	Root      tlog.Hash
	Manifest  blobs.Hash
	Cosigners []Cosignature
	Age       time.Duration // age of the newest cosignature
	Fresh     bool          // the head satisfies the policy's MaxAge
}

// Status reports the mirror's head. It returns
// [tlogiroh.ErrNoCheckpoint] before the first successful ingest.
func (m *Mirror) Status() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg == nil {
		return Status{}, tlogiroh.ErrNoCheckpoint
	}
	return m.status(), nil
}

// Index returns an index over the mirror's own manifest, reading blobs from
// its store. It returns [tlogiroh.ErrNoCheckpoint] before the first
// successful ingest.
func (m *Mirror) Index(ctx context.Context) (*Index, error) {
	m.mu.Lock()
	root, size, ok := m.root, m.head.Tree.N, m.headMsg != nil
	m.mu.Unlock()
	if !ok {
		return nil, tlogiroh.ErrNoCheckpoint
	}
	return OpenIndex(ctx, tlogiroh.StoreBlobGetter(m.store), root, size)
}

// Update fetches the log's current checkpoint through f and ingests up to
// it. It is the ordinary mirror loop step.
func (m *Mirror) Update(ctx context.Context, f Fetcher) (Status, error) {
	msg, err := f.Fetch(ctx, "checkpoint")
	if err != nil {
		return Status{}, err
	}
	return m.Ingest(ctx, f, msg)
}

// Ingest verifies the signed checkpoint msg against the mirror's policy and
// fetches, verifies, and stores every tile the new tree needs that the
// mirror does not already hold, reading them through f. On success the
// mirror's head and manifest advance to the new tree.
//
// A checkpoint smaller than the head is [tlogiroh.ErrRollback]; one of the
// same size with a different root hash is a *[tlogiroh.EquivocationError].
// A checkpoint equal to the head only refreshes its cosignatures.
func (m *Mirror) Ingest(ctx context.Context, f Fetcher, msg []byte) (Status, error) {
	cp, cosigs, err := m.policy.Open(msg)
	if err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg != nil {
		switch {
		case cp.Tree.N < m.head.Tree.N:
			return Status{}, fmt.Errorf("%w: got size %d, head size %d", tlogiroh.ErrRollback, cp.Tree.N, m.head.Tree.N)
		case cp.Tree.N == m.head.Tree.N:
			if cp.Tree.Hash != m.head.Tree.Hash {
				return Status{}, &tlogiroh.EquivocationError{Proof: tlogiroh.Equivocation{First: m.headMsg, Second: msg}}
			}
			m.headMsg, m.cosigs = bytes.Clone(msg), cosigs
			return m.status(), nil
		}
	}
	if err := m.ingest(ctx, f, cp); err != nil {
		return Status{}, err
	}
	m.headMsg, m.head, m.cosigs = bytes.Clone(msg), cp, cosigs
	if _, err := m.publish(ctx); err != nil {
		return Status{}, err
	}
	return m.status(), nil
}

// ingest is the regeneratable core of Ingest. It runs with m.mu held and
// leaves the mirror's stored tiles and manifest describing cp's tree.
func (m *Mirror) ingest(ctx context.Context, f Fetcher, cp tlogiroh.Checkpoint) error {
	old := m.head.Tree.N
	staged, err := m.fetchHashTiles(ctx, f, cp.Tree.N, old)
	if err != nil {
		return err
	}
	if err := m.verifyHashTiles(ctx, cp, old, staged); err != nil {
		return err
	}
	if err := m.storeHashTiles(ctx, cp.Tree.N, staged); err != nil {
		return err
	}
	return m.ingestBundles(ctx, f, cp.Tree.N, old)
}

// changedRange returns the tiles at level l that a tree growing from old to
// n changes: the last tile of the old tree, which may have widened, and
// every tile after it.
func changedRange(n, old int64, l int) (first, last int64) {
	first = max(0, tileCount(old, l)-1)
	return first, tileCount(n, l)
}

// fetchHashTiles fetches the hash tiles a tree of size n needs and the
// mirror does not already hold, keyed by coordinate.
func (m *Mirror) fetchHashTiles(ctx context.Context, f Fetcher, n, old int64) (map[tlog.Tile][]byte, error) {
	staged := make(map[tlog.Tile][]byte)
	for _, l := range hashLevels(n) {
		first, last := changedRange(n, old, l)
		for i := first; i < last; i++ {
			t := tlog.Tile{H: TileHeight, L: l, N: i, W: tileWidthAt(n, l, i)}
			data, err := f.Fetch(ctx, TilePath(t))
			if err != nil {
				return nil, err
			}
			if len(data) != t.W*tlog.HashSize {
				return nil, fmt.Errorf("sigstoreiroh: tile %s is %d bytes, want %d", TilePath(t), len(data), t.W*tlog.HashSize)
			}
			staged[t] = data
		}
	}
	return staged, nil
}

// verifyHashTiles authenticates the staged tiles against cp with
// [tlog.TileHashReader], which checks every tile it loads against the tree
// hash through its parents. Reading one hash from each new level-0 tile
// forces all of them and their parents to be authenticated.
func (m *Mirror) verifyHashTiles(ctx context.Context, cp tlogiroh.Checkpoint, old int64, staged map[tlog.Tile][]byte) error {
	first, last := changedRange(cp.Tree.N, old, 0)
	if first >= last {
		return nil
	}
	indexes := make([]int64, 0, last-first)
	for i := first; i < last; i++ {
		indexes = append(indexes, tlog.StoredHashIndex(0, i*tileWidth))
	}
	r := tlog.TileHashReader(cp.Tree, stagedTiles{ctx: ctx, mirror: m, staged: staged})
	if _, err := r.ReadHashes(indexes); err != nil {
		return fmt.Errorf("sigstoreiroh: verify tiles against checkpoint of size %d: %w", cp.Tree.N, err)
	}
	return nil
}

// storeHashTiles writes the verified tiles as blobs and records them in the
// mirror's manifest, growing it to a tree of size n.
func (m *Mirror) storeHashTiles(ctx context.Context, n int64, staged map[tlog.Tile][]byte) error {
	levels := hashLevels(n)
	for len(m.hashes) < len(levels) {
		m.hashes = append(m.hashes, nil)
	}
	for _, l := range levels {
		if want := tileCount(n, l); int64(len(m.hashes[l])) < want {
			m.hashes[l] = append(m.hashes[l], make([]blobs.Hash, want-int64(len(m.hashes[l])))...)
		}
	}
	for t, data := range staged {
		hash, err := blobs.WriteBlob(ctx, m.sink, data)
		if err != nil {
			return fmt.Errorf("sigstoreiroh: store tile %s: %w", TilePath(t), err)
		}
		m.hashes[t.L][t.N] = hash
	}
	return nil
}

// ingestBundles fetches, verifies, and stores the entry bundles a tree of
// size n needs and the mirror does not already hold, and files the search
// keys of every entry the tree gained.
func (m *Mirror) ingestBundles(ctx context.Context, f Fetcher, n, old int64) error {
	first, last := changedRange(n, old, EntryLevel)
	if want := tileCount(n, EntryLevel); int64(len(m.entries)) < want {
		m.entries = append(m.entries, make([]blobs.Hash, want-int64(len(m.entries)))...)
	}
	for i := first; i < last; i++ {
		t := tlog.Tile{H: TileHeight, L: EntryLevel, N: i, W: tileWidthAt(n, EntryLevel, i)}
		data, err := f.Fetch(ctx, TilePath(t))
		if err != nil {
			return err
		}
		leaves, err := BundleLeafHashes(data)
		if err != nil {
			return fmt.Errorf("sigstoreiroh: bundle %s: %w", TilePath(t), err)
		}
		if len(leaves) != t.W {
			return fmt.Errorf("sigstoreiroh: bundle %s holds %d entries, want %d", TilePath(t), len(leaves), t.W)
		}
		if err := m.checkLeaves(ctx, i, leaves); err != nil {
			return err
		}
		hash, err := blobs.WriteBlob(ctx, m.sink, data)
		if err != nil {
			return fmt.Errorf("sigstoreiroh: store bundle %s: %w", TilePath(t), err)
		}
		m.entries[i] = hash
		entries, err := SplitBundle(data)
		if err != nil {
			return err
		}
		for j, e := range entries {
			if index := i*tileWidth + int64(j); index >= old {
				m.pending.add(index, EntryKeys(e))
			}
		}
	}
	return m.storeBuckets(ctx)
}

// checkLeaves reports whether the leaf hashes of entry bundle i equal the
// verified level-0 tile at the same coordinate.
func (m *Mirror) checkLeaves(ctx context.Context, i int64, leaves []tlog.Hash) error {
	data, err := blobs.ReadBlob(ctx, m.store, m.hashes[0][i])
	if err != nil {
		return fmt.Errorf("sigstoreiroh: read level-0 tile %d: %w", i, err)
	}
	hashes, err := tileHashes(data)
	if err != nil {
		return err
	}
	if len(hashes) != len(leaves) {
		return fmt.Errorf("sigstoreiroh: entry bundle %d holds %d entries, level-0 tile holds %d hashes", i, len(leaves), len(hashes))
	}
	for j := range leaves {
		if leaves[j] != hashes[j] {
			return fmt.Errorf("sigstoreiroh: entry %d does not hash to its leaf", i*tileWidth+int64(j))
		}
	}
	return nil
}

// storeBuckets writes the search buckets that gained records.
func (m *Mirror) storeBuckets(ctx context.Context) error {
	for n, records := range m.pending {
		data := records
		if prev := m.buckets[n]; prev != blobs.EmptyHash {
			old, err := blobs.ReadBlob(ctx, m.store, prev)
			if err != nil {
				return fmt.Errorf("sigstoreiroh: read search bucket %d: %w", n, err)
			}
			data = append(append([]byte{}, old...), records...)
		}
		hash, err := blobs.WriteBlob(ctx, m.sink, sortedBucket(data))
		if err != nil {
			return fmt.Errorf("sigstoreiroh: store search bucket %d: %w", n, err)
		}
		m.buckets[n] = hash
	}
	clear(m.pending)
	return nil
}

// status reports the mirror's head. It runs with m.mu held.
func (m *Mirror) status() Status {
	s := Status{
		Origin:    m.head.Origin,
		Size:      m.head.Tree.N,
		Root:      m.head.Tree.Hash,
		Manifest:  m.root,
		Cosigners: m.cosigs,
		Fresh:     m.policy.fresh(m.cosigs) == nil,
	}
	now := time.Now
	if m.policy.Now != nil {
		now = m.policy.Now
	}
	var newest time.Time
	for _, c := range m.cosigs {
		if c.Time.After(newest) {
			newest = c.Time
		}
	}
	if !newest.IsZero() {
		s.Age = now().Sub(newest)
	}
	return s
}

// stagedTiles is a [tlog.TileReader] over tiles just fetched and not yet
// stored, falling back to the mirror's stored tiles for the parts of the
// tree that earlier checkpoints already authenticated.
type stagedTiles struct {
	ctx    context.Context
	mirror *Mirror
	staged map[tlog.Tile][]byte
}

func (s stagedTiles) Height() int { return TileHeight }

func (s stagedTiles) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, t := range tiles {
		b, ok := s.staged[t]
		if !ok {
			var err error
			if b, err = s.mirror.storedTile(s.ctx, t); err != nil {
				return nil, err
			}
		}
		if len(b) != t.W*tlog.HashSize {
			return nil, fmt.Errorf("sigstoreiroh: tile %s is %d bytes, want %d", TilePath(t), len(b), t.W*tlog.HashSize)
		}
		data[i] = b
	}
	return data, nil
}

func (s stagedTiles) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

// storedTile returns a hash tile the mirror already holds. It runs with
// m.mu held.
func (m *Mirror) storedTile(ctx context.Context, t tlog.Tile) ([]byte, error) {
	if t.L < 0 || t.L >= len(m.hashes) || t.N < 0 || t.N >= int64(len(m.hashes[t.L])) {
		return nil, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	hash := m.hashes[t.L][t.N]
	if hash == (blobs.Hash{}) {
		return nil, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	return blobs.ReadBlob(ctx, m.store, hash)
}

// Publish writes the mirror's manifest blobs and returns the manifest root
// for the current head. Ingest publishes as it goes, so Publish is only
// needed to recover the root after a restart.
func (m *Mirror) Publish(ctx context.Context) (blobs.Hash, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg == nil {
		return blobs.Hash{}, tlogiroh.ErrNoCheckpoint
	}
	return m.publish(ctx)
}

// publish is the regeneratable core of Publish. It runs with m.mu held.
func (m *Mirror) publish(ctx context.Context) (blobs.Hash, error) {
	manifest := Manifest{Size: m.head.Tree.N, Entries: m.entries, Hashes: m.hashes, Buckets: m.buckets}
	root, err := manifest.Store(ctx, m.sink)
	if err != nil {
		return blobs.Hash{}, err
	}
	m.root = root
	return root, nil
}
