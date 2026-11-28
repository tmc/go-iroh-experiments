package sumdbiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Status describes the current verified state of a Mirror.
type Status struct {
	Origin      string     `json:"origin"`
	Size        int64      `json:"size"`
	Root        tlog.Hash  `json:"root"`
	Manifest    blobs.Hash `json:"manifest"`
	CachedTiles int        `json:"cached_tiles"`
	Lookups     int        `json:"lookups"`
}

// Mirror holds a verified local copy (full or partial) of a Go checksum
// database backed by a content-addressed iroh blobs.Store.
//
// Mirror never stores or serves bytes it has not verified:
//   - Checkpoints are verified with the configured note.Verifier and checked
//     against the previous accepted head for rollback and split-view
//     equivocation via tlog.CheckTree.
//   - Hash tiles are verified against the accepted tree head with
//     tlog.TileHashReader.
//   - Data tiles are verified by checking tlog.RecordHash of every record
//     against the verified level-0 hash tile.
//   - Lookups are verified against the accepted tree head before caching.
//
// Mirror implements golang.org/x/mod/sumdb.ServerOps and is safe for
// concurrent use.
type Mirror struct {
	origin   string
	verifier note.Verifier
	store    blobs.Store
	sink     blobs.Sink
	upstream Fetcher

	mu       sync.Mutex
	headMsg  []byte
	head     Checkpoint
	data     []blobs.Hash         // full-ingest data tile hashes
	hashes   [][]blobs.Hash       // full-ingest hash tile hashes [level][index]
	root     blobs.Hash           // derived manifest root (when full-ingested)
	tiles    map[tileKey]tileItem // on-demand verified tile cache
	lookups  map[module.Version]int64
	records  map[int64][]byte // on-demand verified single-record cache
	peerIx   *Index           // optional peer manifest index for P2P reads
}

type tileKey struct {
	L int
	N int64
}

type tileItem struct {
	W    int
	Hash blobs.Hash
}

// MirrorOption configures a Mirror.
type MirrorOption func(*Mirror)

// WithOrigin sets the expected checkpoint origin line (default DefaultOrigin).
func WithOrigin(origin string) MirrorOption {
	return func(m *Mirror) {
		if origin != "" {
			m.origin = origin
		}
	}
}

// WithUpstream configures an upstream Fetcher (such as HTTPFetcher) used as a
// fallback on local/peer cache misses.
func WithUpstream(f Fetcher) MirrorOption {
	return func(m *Mirror) {
		m.upstream = f
	}
}

// NewMirror returns a new Mirror verifying checkpoints with v and storing
// verified blobs in store (which must implement blobs.Sink).
func NewMirror(v note.Verifier, store blobs.Store, opts ...MirrorOption) (*Mirror, error) {
	if v == nil {
		return nil, errors.New("sumdbiroh: nil verifier")
	}
	if store == nil {
		return nil, errors.New("sumdbiroh: nil blob store")
	}
	sink, ok := store.(blobs.Sink)
	if !ok {
		return nil, errors.New("sumdbiroh: blob store does not accept new blobs")
	}
	m := &Mirror{
		origin:   DefaultOrigin,
		verifier: v,
		store:    store,
		sink:     sink,
		tiles:    make(map[tileKey]tileItem),
		lookups:  make(map[module.Version]int64),
		records:  make(map[int64][]byte),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m, nil
}

// Origin returns the expected checkpoint origin line.
func (m *Mirror) Origin() string { return m.origin }

// Verifier returns the note.Verifier used to verify checkpoints.
func (m *Mirror) Verifier() note.Verifier { return m.verifier }

// Blobs returns the underlying content-addressed blob store.
func (m *Mirror) Blobs() blobs.Store { return m.store }

// SetPeerIndex configures a peer manifest Index used to satisfy tile misses
// before falling back to upstream HTTP.
func (m *Mirror) SetPeerIndex(ix *Index) {
	m.mu.Lock()
	m.peerIx = ix
	m.mu.Unlock()
}

// Head returns the accepted Checkpoint and its raw signed note bytes, or
// ErrNoCheckpoint if no checkpoint has been accepted yet.
func (m *Mirror) Head() (Checkpoint, []byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg == nil {
		return Checkpoint{}, nil, ErrNoCheckpoint
	}
	return m.head, bytes.Clone(m.headMsg), nil
}

// Status returns a snapshot of the mirror's verified state.
func (m *Mirror) Status() (Status, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.headMsg == nil {
		return Status{}, ErrNoCheckpoint
	}
	return m.statusLocked(), nil
}

func (m *Mirror) statusLocked() Status {
	return Status{
		Origin:      m.head.Origin,
		Size:        m.head.Tree.N,
		Root:        m.head.Tree.Hash,
		Manifest:    m.root,
		CachedTiles: len(m.tiles),
		Lookups:     len(m.lookups),
	}
}

// Index returns an Index over the mirror's own derived manifest, reading blobs
// from its local store.
func (m *Mirror) Index(ctx context.Context) (*Index, error) {
	m.mu.Lock()
	root, size, ok := m.root, m.head.Tree.N, m.headMsg != nil && m.root != (blobs.Hash{})
	m.mu.Unlock()
	if !ok {
		return nil, ErrNoCheckpoint
	}
	return OpenIndex(ctx, StoreBlobGetter(m.store), root, size)
}

// Update fetches /latest from f and ingests all new tiles up to that tree head.
func (m *Mirror) Update(ctx context.Context, f Fetcher) (Status, error) {
	msg, err := f.Fetch(ctx, "/latest")
	if err != nil {
		return Status{}, err
	}
	return m.Ingest(ctx, f, msg)
}

// Ingest verifies the signed checkpoint msg, checks for rollback and
// split-view equivocation (using tlog.CheckTree when advancing from an
// existing head), fetches and verifies all new hash and data tiles via f,
// stores them as content-addressed blobs, indexes module lookups from data
// tiles, and publishes the derived Manifest root.
func (m *Mirror) Ingest(ctx context.Context, f Fetcher, msg []byte) (Status, error) {
	cp, err := ParseCheckpoint(msg, m.verifier, m.origin)
	if err != nil {
		return Status{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.headMsg != nil {
		switch {
		case cp.Tree.N < m.head.Tree.N:
			return Status{}, fmt.Errorf("%w: got size %d, head size %d", ErrRollback, cp.Tree.N, m.head.Tree.N)
		case cp.Tree.N == m.head.Tree.N:
			if cp.Tree.Hash != m.head.Tree.Hash {
				return Status{}, &EquivocationError{
					OldSize: m.head.Tree.N,
					OldHash: m.head.Tree.Hash,
					NewSize: cp.Tree.N,
					NewHash: cp.Tree.Hash,
					First:   bytes.Clone(m.headMsg),
					Second:  bytes.Clone(msg),
				}
			}
			m.headMsg = bytes.Clone(msg)
			return m.statusLocked(), nil
		}
	}

	old := m.head.Tree.N
	staged, err := m.fetchHashTilesLocked(ctx, f, cp.Tree.N, old)
	if err != nil {
		return Status{}, err
	}
	if err := m.verifyHashTilesLocked(ctx, cp, old, staged); err != nil {
		return Status{}, err
	}
	// If we already had a non-empty head, verify that the new tree contains
	// the previous tree as a prefix using tlog.ProveTree + tlog.CheckTree.
	if m.headMsg != nil && old > 0 {
		hr := tlog.TileHashReader(cp.Tree, stagedTileReader{ctx: ctx, mirror: m, staged: staged})
		proof, err := tlog.ProveTree(cp.Tree.N, old, hr)
		if err != nil {
			return Status{}, &EquivocationError{
				OldSize: old,
				OldHash: m.head.Tree.Hash,
				NewSize: cp.Tree.N,
				NewHash: cp.Tree.Hash,
				First:   bytes.Clone(m.headMsg),
				Second:  bytes.Clone(msg),
				Cause:   fmt.Errorf("prove tree consistency: %w", err),
			}
		}
		if err := tlog.CheckTree(proof, cp.Tree.N, cp.Tree.Hash, old, m.head.Tree.Hash); err != nil {
			return Status{}, &EquivocationError{
				OldSize: old,
				OldHash: m.head.Tree.Hash,
				NewSize: cp.Tree.N,
				NewHash: cp.Tree.Hash,
				First:   bytes.Clone(m.headMsg),
				Second:  bytes.Clone(msg),
				Cause:   err,
			}
		}
	}

	if err := m.storeHashTilesLocked(ctx, cp.Tree.N, staged); err != nil {
		return Status{}, err
	}
	if err := m.ingestDataTilesLocked(ctx, f, cp.Tree.N, old); err != nil {
		return Status{}, err
	}

	m.headMsg = bytes.Clone(msg)
	m.head = cp
	if _, err := m.publishLocked(ctx); err != nil {
		return Status{}, err
	}
	return m.statusLocked(), nil
}

// AdoptCheckpoint verifies msg and advances the mirror's head for on-demand
// gateway caching without eagerly fetching all tiles of the tree. When
// advancing from a prior head of size old > 0, it verifies consistency against
// the prior head using tlog.ProveTree + tlog.CheckTree (fetching only the
// O(log N) tiles needed for the consistency proof via f).
func (m *Mirror) AdoptCheckpoint(ctx context.Context, msg []byte, f Fetcher) (Checkpoint, error) {
	cp, err := ParseCheckpoint(msg, m.verifier, m.origin)
	if err != nil {
		return Checkpoint{}, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.headMsg != nil {
		switch {
		case cp.Tree.N < m.head.Tree.N:
			return Checkpoint{}, fmt.Errorf("%w: got size %d, head size %d", ErrRollback, cp.Tree.N, m.head.Tree.N)
		case cp.Tree.N == m.head.Tree.N:
			if cp.Tree.Hash != m.head.Tree.Hash {
				return Checkpoint{}, &EquivocationError{
					OldSize: m.head.Tree.N,
					OldHash: m.head.Tree.Hash,
					NewSize: cp.Tree.N,
					NewHash: cp.Tree.Hash,
					First:   bytes.Clone(m.headMsg),
					Second:  bytes.Clone(msg),
				}
			}
			m.headMsg = bytes.Clone(msg)
			return cp, nil
		}
		if m.head.Tree.N > 0 {
			old := m.head.Tree.N
			tr := onDemandTileReader{ctx: ctx, mirror: m, fetcher: f}
			hr := tlog.TileHashReader(cp.Tree, tr)
			proof, err := tlog.ProveTree(cp.Tree.N, old, hr)
			if err != nil {
				return Checkpoint{}, &EquivocationError{
					OldSize: old,
					OldHash: m.head.Tree.Hash,
					NewSize: cp.Tree.N,
					NewHash: cp.Tree.Hash,
					First:   bytes.Clone(m.headMsg),
					Second:  bytes.Clone(msg),
					Cause:   fmt.Errorf("prove tree consistency: %w", err),
				}
			}
			if err := tlog.CheckTree(proof, cp.Tree.N, cp.Tree.Hash, old, m.head.Tree.Hash); err != nil {
				return Checkpoint{}, &EquivocationError{
					OldSize: old,
					OldHash: m.head.Tree.Hash,
					NewSize: cp.Tree.N,
					NewHash: cp.Tree.Hash,
					First:   bytes.Clone(m.headMsg),
					Second:  bytes.Clone(msg),
					Cause:   err,
				}
			}
		}
	}
	m.headMsg = bytes.Clone(msg)
	m.head = cp
	return cp, nil
}

func changedRange(n, old int64, l int) (first, last int64) {
	first = max(0, tileCount(old, l)-1)
	return first, tileCount(n, l)
}

func (m *Mirror) fetchHashTilesLocked(ctx context.Context, f Fetcher, n, old int64) (map[tlog.Tile][]byte, error) {
	staged := make(map[tlog.Tile][]byte)
	for _, l := range hashLevels(n) {
		first, last := changedRange(n, old, l)
		for i := first; i < last; i++ {
			t := tlog.Tile{H: TileHeight, L: l, N: i, W: tileWidthAt(n, l, i)}
			data, err := f.Fetch(ctx, "/"+TilePath(t))
			if err != nil {
				return nil, err
			}
			if len(data) != t.W*tlog.HashSize {
				return nil, fmt.Errorf("sumdbiroh: tile %s is %d bytes, want %d", TilePath(t), len(data), t.W*tlog.HashSize)
			}
			staged[t] = data
		}
	}
	return staged, nil
}

func (m *Mirror) verifyHashTilesLocked(ctx context.Context, cp Checkpoint, old int64, staged map[tlog.Tile][]byte) error {
	first, last := changedRange(cp.Tree.N, old, 0)
	if first >= last {
		return nil
	}
	indexes := make([]int64, 0, last-first)
	for i := first; i < last; i++ {
		indexes = append(indexes, tlog.StoredHashIndex(0, i*tileWidth))
	}
	r := tlog.TileHashReader(cp.Tree, stagedTileReader{ctx: ctx, mirror: m, staged: staged})
	if _, err := r.ReadHashes(indexes); err != nil {
		return fmt.Errorf("sumdbiroh: verify tiles against checkpoint of size %d: %w", cp.Tree.N, err)
	}
	return nil
}

func (m *Mirror) storeHashTilesLocked(ctx context.Context, n int64, staged map[tlog.Tile][]byte) error {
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
			return fmt.Errorf("sumdbiroh: store tile %s: %w", TilePath(t), err)
		}
		m.hashes[t.L][t.N] = hash
		m.tiles[tileKey{L: t.L, N: t.N}] = tileItem{W: t.W, Hash: hash}
	}
	return nil
}

func (m *Mirror) ingestDataTilesLocked(ctx context.Context, f Fetcher, n, old int64) error {
	first, last := changedRange(n, old, DataLevel)
	if want := tileCount(n, DataLevel); int64(len(m.data)) < want {
		m.data = append(m.data, make([]blobs.Hash, want-int64(len(m.data)))...)
	}
	for i := first; i < last; i++ {
		t := tlog.Tile{H: TileHeight, L: DataLevel, N: i, W: tileWidthAt(n, DataLevel, i)}
		data, err := f.Fetch(ctx, "/"+TilePath(t))
		if err != nil {
			return err
		}
		recs, err := ParseDataTile(data)
		if err != nil {
			return fmt.Errorf("sumdbiroh: parse data tile %s: %w", TilePath(t), err)
		}
		if len(recs) != t.W {
			return fmt.Errorf("sumdbiroh: data tile %s holds %d records, want %d", TilePath(t), len(recs), t.W)
		}
		if err := m.verifyDataTileRecordsLocked(ctx, i, recs); err != nil {
			return err
		}
		hash, err := blobs.WriteBlob(ctx, m.sink, data)
		if err != nil {
			return fmt.Errorf("sumdbiroh: store data tile %s: %w", TilePath(t), err)
		}
		m.data[i] = hash
		m.tiles[tileKey{L: DataLevel, N: i}] = tileItem{W: t.W, Hash: hash}
		for j, rec := range recs {
			id := i*tileWidth + int64(j)
			if path, ver, ok := ParseRecordModule(rec); ok {
				m.lookups[module.Version{Path: path, Version: ver}] = id
			}
		}
	}
	return nil
}

func (m *Mirror) verifyDataTileRecordsLocked(ctx context.Context, tileIdx int64, recs [][]byte) error {
	l0data, err := m.storedHashTileLocked(ctx, 0, tileIdx)
	if err != nil {
		return fmt.Errorf("sumdbiroh: read level-0 tile %d: %w", tileIdx, err)
	}
	if len(l0data) < len(recs)*tlog.HashSize {
		return fmt.Errorf("sumdbiroh: level-0 tile %d has %d hashes, data tile has %d records", tileIdx, len(l0data)/tlog.HashSize, len(recs))
	}
	for j, rec := range recs {
		got := tlog.RecordHash(rec)
		var want tlog.Hash
		copy(want[:], l0data[j*tlog.HashSize:(j+1)*tlog.HashSize])
		if got != want {
			return fmt.Errorf("sumdbiroh: record %d hash mismatch against level-0 tile", tileIdx*tileWidth+int64(j))
		}
	}
	return nil
}

func (m *Mirror) storedHashTileLocked(ctx context.Context, l int, n int64) ([]byte, error) {
	if l >= 0 && l < len(m.hashes) && n >= 0 && n < int64(len(m.hashes[l])) {
		if h := m.hashes[l][n]; h != (blobs.Hash{}) {
			return blobs.ReadBlob(ctx, m.store, h)
		}
	}
	if item, ok := m.tiles[tileKey{L: l, N: n}]; ok {
		return blobs.ReadBlob(ctx, m.store, item.Hash)
	}
	return nil, fmt.Errorf("%w: tile %d/%d", ErrNotFound, l, n)
}

func (m *Mirror) publishLocked(ctx context.Context) (blobs.Hash, error) {
	manifest := Manifest{
		Size:   m.head.Tree.N,
		Data:   m.data,
		Hashes: m.hashes,
	}
	root, err := manifest.Store(ctx, m.sink)
	if err != nil {
		return blobs.Hash{}, err
	}
	m.root = root
	return root, nil
}

// --- sumdb.ServerOps implementation ---

// Signed returns the latest verified signed tree head. If the mirror has no
// head yet and an upstream Fetcher is configured, Signed fetches and verifies
// /latest from upstream.
func (m *Mirror) Signed(ctx context.Context) ([]byte, error) {
	m.mu.Lock()
	if m.headMsg != nil {
		msg := bytes.Clone(m.headMsg)
		m.mu.Unlock()
		return msg, nil
	}
	up := m.upstream
	m.mu.Unlock()

	if up == nil {
		return nil, ErrNoCheckpoint
	}
	msg, err := up.Fetch(ctx, "/latest")
	if err != nil {
		return nil, err
	}
	if _, err := m.AdoptCheckpoint(ctx, msg, up); err != nil {
		return nil, err
	}
	return msg, nil
}

// ReadTileData implements sumdb.ServerOps. It returns the verified hash tile t
// from the local blob store, a peer manifest index, or upstream HTTP (verifying
// against the accepted tree head before storing).
func (m *Mirror) ReadTileData(ctx context.Context, t tlog.Tile) ([]byte, error) {
	if t.H != TileHeight {
		return nil, fmt.Errorf("%w: unsupported tile height %d", ErrNotFound, t.H)
	}
	// Fast path: check local blob store.
	m.mu.Lock()
	if item, ok := m.tiles[tileKey{L: t.L, N: t.N}]; ok && item.W >= t.W {
		h := item.Hash
		m.mu.Unlock()
		data, err := blobs.ReadBlob(ctx, m.store, h)
		if err == nil {
			return sliceTile(t, data)
		}
	} else {
		head := m.head
		hasHead := m.headMsg != nil
		peerIx := m.peerIx
		up := m.upstream
		m.mu.Unlock()

		if !hasHead {
			if _, err := m.Signed(ctx); err != nil {
				return nil, err
			}
			m.mu.Lock()
			head = m.head
			peerIx = m.peerIx
			up = m.upstream
			m.mu.Unlock()
		}

		// Try peer manifest first, then upstream.
		var raw []byte
		var err error
		if peerIx != nil {
			raw, err = peerIx.Tile(ctx, t)
		}
		if (peerIx == nil || err != nil) && up != nil {
			raw, err = up.Fetch(ctx, "/"+TilePath(t))
		}
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
		}
		if len(raw) != t.W*tlog.HashSize {
			return nil, fmt.Errorf("sumdbiroh: tile %s is %d bytes, want %d", TilePath(t), len(raw), t.W*tlog.HashSize)
		}
		// Verify the fetched tile against the accepted tree head before storing.
		if err := m.verifySingleHashTile(ctx, head.Tree, t, raw, peerIx, up); err != nil {
			return nil, err
		}
		h, err := blobs.WriteBlob(ctx, m.sink, raw)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		if cur, ok := m.tiles[tileKey{L: t.L, N: t.N}]; !ok || t.W > cur.W {
			m.tiles[tileKey{L: t.L, N: t.N}] = tileItem{W: t.W, Hash: h}
		}
		m.mu.Unlock()
		return raw, nil
	}
	return nil, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
}

// ReadDataTile returns the verified data tile t (t.L == DataLevel).
func (m *Mirror) ReadDataTile(ctx context.Context, t tlog.Tile) ([]byte, error) {
	if t.H != TileHeight || t.L != DataLevel {
		return nil, fmt.Errorf("%w: invalid data tile %s", ErrNotFound, TilePath(t))
	}
	m.mu.Lock()
	if item, ok := m.tiles[tileKey{L: DataLevel, N: t.N}]; ok && item.W >= t.W {
		h := item.Hash
		m.mu.Unlock()
		data, err := blobs.ReadBlob(ctx, m.store, h)
		if err == nil {
			return sliceTile(t, data)
		}
	} else {
		peerIx := m.peerIx
		up := m.upstream
		m.mu.Unlock()

		var raw []byte
		var err error
		if peerIx != nil {
			raw, err = peerIx.Tile(ctx, t)
		}
		if (peerIx == nil || err != nil) && up != nil {
			raw, err = up.Fetch(ctx, "/"+TilePath(t))
		}
		if err != nil {
			return nil, err
		}
		if raw == nil {
			return nil, fmt.Errorf("%w: data tile %s", ErrNotFound, TilePath(t))
		}
		recs, err := ParseDataTile(raw)
		if err != nil {
			return nil, err
		}
		if len(recs) != t.W {
			return nil, fmt.Errorf("sumdbiroh: data tile %s holds %d records, want %d", TilePath(t), len(recs), t.W)
		}
		// Verify every record hash against the verified level-0 tile.
		l0, err := m.ReadTileData(ctx, tlog.Tile{H: TileHeight, L: 0, N: t.N, W: t.W})
		if err != nil {
			return nil, fmt.Errorf("sumdbiroh: verify data tile %s: %w", TilePath(t), err)
		}
		for j, rec := range recs {
			got := tlog.RecordHash(rec)
			var want tlog.Hash
			copy(want[:], l0[j*tlog.HashSize:(j+1)*tlog.HashSize])
			if got != want {
				return nil, fmt.Errorf("sumdbiroh: data tile %s record %d hash mismatch", TilePath(t), j)
			}
		}
		h, err := blobs.WriteBlob(ctx, m.sink, raw)
		if err != nil {
			return nil, err
		}
		m.mu.Lock()
		if cur, ok := m.tiles[tileKey{L: DataLevel, N: t.N}]; !ok || t.W > cur.W {
			m.tiles[tileKey{L: DataLevel, N: t.N}] = tileItem{W: t.W, Hash: h}
		}
		for j, rec := range recs {
			id := t.N*tileWidth + int64(j)
			if path, ver, ok := ParseRecordModule(rec); ok {
				m.lookups[module.Version{Path: path, Version: ver}] = id
			}
		}
		m.mu.Unlock()
		return raw, nil
	}
	return nil, fmt.Errorf("%w: data tile %s", ErrNotFound, TilePath(t))
}

// ReadRecords implements sumdb.ServerOps. It returns the content for the n
// records id through id+n-1, reading from verified data tiles or cached
// verified lookup records.
func (m *Mirror) ReadRecords(ctx context.Context, id, n int64) ([][]byte, error) {
	if id < 0 || n <= 0 {
		return nil, fmt.Errorf("%w: invalid record range %d+%d", ErrNotFound, id, n)
	}
	// Fast path for a single record cached from an on-demand /lookup.
	if n == 1 {
		m.mu.Lock()
		if rec, ok := m.records[id]; ok {
			m.mu.Unlock()
			return [][]byte{bytes.Clone(rec)}, nil
		}
		m.mu.Unlock()
	}

	m.mu.Lock()
	headN := m.head.Tree.N
	hasHead := m.headMsg != nil
	m.mu.Unlock()
	if !hasHead {
		if _, err := m.Signed(ctx); err != nil {
			return nil, err
		}
		m.mu.Lock()
		headN = m.head.Tree.N
		m.mu.Unlock()
	}
	if id+n > headN {
		return nil, fmt.Errorf("%w: records %d..%d beyond tree size %d", ErrNotFound, id, id+n-1, headN)
	}

	out := make([][]byte, 0, n)
	cur := id
	end := id + n
	for cur < end {
		tileIdx := cur / tileWidth
		offset := int(cur % tileWidth)
		w := tileWidthAt(headN, DataLevel, tileIdx)
		data, err := m.ReadDataTile(ctx, tlog.Tile{H: TileHeight, L: DataLevel, N: tileIdx, W: w})
		if err != nil {
			return nil, err
		}
		recs, err := ParseDataTile(data)
		if err != nil {
			return nil, err
		}
		take := min(int(end-cur), len(recs)-offset)
		if take <= 0 {
			return nil, fmt.Errorf("%w: record %d missing from data tile %d", ErrNotFound, cur, tileIdx)
		}
		out = append(out, recs[offset:offset+take]...)
		cur += int64(take)
	}
	return out, nil
}

// Lookup implements sumdb.ServerOps. It returns the record ID for module
// version mv from the derived local index, or falls back to upstream
// /lookup/<mod>@<ver> and verifies the returned record against the signed tree
// before caching it.
func (m *Mirror) Lookup(ctx context.Context, mv module.Version) (int64, error) {
	m.mu.Lock()
	if id, ok := m.lookups[mv]; ok {
		m.mu.Unlock()
		return id, nil
	}
	up := m.upstream
	m.mu.Unlock()

	if up == nil {
		return 0, fmt.Errorf("%w: %s", ErrNotFound, mv)
	}
	escPath, err := module.EscapePath(mv.Path)
	if err != nil {
		return 0, fmt.Errorf("sumdbiroh: escape path %q: %w", mv.Path, err)
	}
	escVer, err := module.EscapeVersion(mv.Version)
	if err != nil {
		return 0, fmt.Errorf("sumdbiroh: escape version %q: %w", mv.Version, err)
	}
	body, err := up.Fetch(ctx, "/lookup/"+escPath+"@"+escVer)
	if err != nil {
		return 0, err
	}
	id, rec, signedTree, err := parseLookupResponse(body)
	if err != nil {
		return 0, err
	}
	// Verify the module path & version in the record match the request.
	gotPath, gotVer, ok := ParseRecordModule(rec)
	if !ok || gotPath != mv.Path || gotVer != mv.Version {
		return 0, fmt.Errorf("sumdbiroh: lookup record for %s@%s returned %s@%s", mv.Path, mv.Version, gotPath, gotVer)
	}
	// Verify and adopt the signed checkpoint returned with the lookup.
	cp, err := m.AdoptCheckpoint(ctx, signedTree, up)
	if err != nil {
		return 0, err
	}
	if id < 0 || id >= cp.Tree.N {
		return 0, fmt.Errorf("sumdbiroh: lookup record ID %d out of range for tree size %d", id, cp.Tree.N)
	}
	// Verify the record hash against the verified level-0 tile of cp.Tree.
	tileIdx := id / tileWidth
	offset := int(id % tileWidth)
	w := tileWidthAt(cp.Tree.N, 0, tileIdx)
	l0, err := m.ReadTileData(ctx, tlog.Tile{H: TileHeight, L: 0, N: tileIdx, W: w})
	if err != nil {
		return 0, fmt.Errorf("sumdbiroh: verify lookup %s: %w", mv, err)
	}
	gotHash := tlog.RecordHash(rec)
	var wantHash tlog.Hash
	copy(wantHash[:], l0[offset*tlog.HashSize:(offset+1)*tlog.HashSize])
	if gotHash != wantHash {
		return 0, fmt.Errorf("sumdbiroh: lookup record %d hash mismatch", id)
	}
	m.mu.Lock()
	m.lookups[mv] = id
	m.records[id] = bytes.Clone(rec)
	m.mu.Unlock()
	return id, nil
}

// parseLookupResponse parses a Go sumdb /lookup/<mod>@<ver> response:
//
//	<recordID>\n
//	<record lines>\n
//	\n
//	<signed tree note>
func parseLookupResponse(body []byte) (id int64, rec []byte, signedTree []byte, err error) {
	firstNL := bytes.IndexByte(body, '\n')
	if firstNL <= 0 {
		return 0, nil, nil, errors.New("sumdbiroh: malformed lookup response: missing record ID")
	}
	id, err = strconv.ParseInt(strings.TrimSpace(string(body[:firstNL])), 10, 64)
	if err != nil || id < 0 {
		return 0, nil, nil, fmt.Errorf("sumdbiroh: malformed lookup record ID: %w", err)
	}
	rest := body[firstNL+1:]
	sep := bytes.Index(rest, []byte("\n\n"))
	if sep < 0 {
		return 0, nil, nil, errors.New("sumdbiroh: malformed lookup response: missing signed tree")
	}
	rec = bytes.Clone(rest[:sep+1])
	signedTree = bytes.Clone(rest[sep+2:])
	return id, rec, signedTree, nil
}

// verifySingleHashTile verifies one fetched hash tile t against tree using
// tlog.TileHashReader, loading any needed parent tiles from the local cache,
// peer manifest, or upstream.
func (m *Mirror) verifySingleHashTile(ctx context.Context, tree tlog.Tree, t tlog.Tile, raw []byte, peerIx *Index, up Fetcher) error {
	if tree.N == 0 {
		return fmt.Errorf("%w: empty tree", ErrNotFound)
	}
	// Compute a stored hash index inside tile t to force tlog.TileHashReader
	// to load and verify tile t and its ancestors up to tree.Hash.
	idx := tlog.StoredHashIndex(t.L*TileHeight, t.N*tileWidth)
	tr := singleTileVerifyReader{
		ctx:    ctx,
		mirror: m,
		target: t,
		raw:    raw,
		peerIx: peerIx,
		up:     up,
	}
	hr := tlog.TileHashReader(tree, tr)
	if _, err := hr.ReadHashes([]int64{idx}); err != nil {
		return fmt.Errorf("sumdbiroh: verify tile %s: %w", TilePath(t), err)
	}
	return nil
}

type stagedTileReader struct {
	ctx    context.Context
	mirror *Mirror
	staged map[tlog.Tile][]byte
}

func (s stagedTileReader) Height() int { return TileHeight }

func (s stagedTileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, t := range tiles {
		b, ok := s.staged[t]
		if !ok {
			var err error
			b, err = s.mirror.storedHashTileLocked(s.ctx, t.L, t.N)
			if err != nil {
				return nil, err
			}
			b, err = sliceTile(t, b)
			if err != nil {
				return nil, err
			}
		}
		if len(b) != t.W*tlog.HashSize {
			return nil, fmt.Errorf("sumdbiroh: tile %s is %d bytes, want %d", TilePath(t), len(b), t.W*tlog.HashSize)
		}
		data[i] = b
	}
	return data, nil
}

func (s stagedTileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

type onDemandTileReader struct {
	ctx     context.Context
	mirror  *Mirror
	fetcher Fetcher
}

func (r onDemandTileReader) Height() int { return TileHeight }

func (r onDemandTileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(tiles))
	for i, t := range tiles {
		if item, ok := r.mirror.tiles[tileKey{L: t.L, N: t.N}]; ok && item.W >= t.W {
			b, err := blobs.ReadBlob(r.ctx, r.mirror.store, item.Hash)
			if err == nil {
				b, err = sliceTile(t, b)
				if err == nil {
					out[i] = b
					continue
				}
			}
		}
		if r.mirror.peerIx != nil {
			if b, err := r.mirror.peerIx.Tile(r.ctx, t); err == nil {
				out[i] = b
				continue
			}
		}
		if r.fetcher == nil {
			return nil, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
		}
		b, err := r.fetcher.Fetch(r.ctx, "/"+TilePath(t))
		if err != nil {
			return nil, err
		}
		out[i] = b
	}
	return out, nil
}

func (r onDemandTileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

type singleTileVerifyReader struct {
	ctx    context.Context
	mirror *Mirror
	target tlog.Tile
	raw    []byte
	peerIx *Index
	up     Fetcher
}

func (r singleTileVerifyReader) Height() int { return TileHeight }

func (r singleTileVerifyReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	out := make([][]byte, len(tiles))
	for i, t := range tiles {
		if t == r.target {
			out[i] = r.raw
			continue
		}
		r.mirror.mu.Lock()
		item, ok := r.mirror.tiles[tileKey{L: t.L, N: t.N}]
		r.mirror.mu.Unlock()
		if ok && item.W >= t.W {
			if b, err := blobs.ReadBlob(r.ctx, r.mirror.store, item.Hash); err == nil {
				if b, err = sliceTile(t, b); err == nil {
					out[i] = b
					continue
				}
			}
		}
		if r.peerIx != nil {
			if b, err := r.peerIx.Tile(r.ctx, t); err == nil {
				out[i] = b
				continue
			}
		}
		if r.up != nil {
			if b, err := r.up.Fetch(r.ctx, "/"+TilePath(t)); err == nil {
				out[i] = b
				continue
			}
		}
		return nil, fmt.Errorf("%w: parent tile %s", ErrNotFound, TilePath(t))
	}
	return out, nil
}

func (r singleTileVerifyReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}
