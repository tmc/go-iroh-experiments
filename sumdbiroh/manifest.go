package sumdbiroh

import (
	"context"
	"fmt"
	"sync"

	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

// ChunkSize is the number of tile hashes in one manifest chunk blob.
// At 4096 hashes per chunk, each chunk is 128 KiB and successive tree heads
// share almost all chunk blobs.
const ChunkSize = 4096

// BlobGetter fetches the verified bytes of a single content-addressed blob by
// hash. Implementations must verify that the returned bytes hash to hash.
type BlobGetter func(ctx context.Context, hash blobs.Hash) ([]byte, error)

// StoreBlobGetter returns a BlobGetter backed by a local blobs.Store.
func StoreBlobGetter(store blobs.Store) BlobGetter {
	return func(ctx context.Context, hash blobs.Hash) ([]byte, error) {
		return blobs.ReadBlob(ctx, store, hash)
	}
}

// Manifest is the derived, deterministic index of a sumdb tree at size Size:
// the blob hash of every data tile and every hash tile at that size.
// Two honest mirrors that ingest the same tree independently produce
// byte-identical manifests and therefore the exact same root blobs.Hash.
type Manifest struct {
	Size   int64          // tree size the manifest describes
	Data   []blobs.Hash   // data tile blobs, indexed by tile number
	Hashes [][]blobs.Hash // Hashes[l][n] is hash tile n at level l
}

// Store writes the manifest's chunk and level blobs into s and returns the
// manifest root: a HashSequence of level manifests in order
// [data, level-0, level-1, ...].
func (m *Manifest) Store(ctx context.Context, s blobs.Sink) (blobs.Hash, error) {
	if err := m.check(); err != nil {
		return blobs.Hash{}, err
	}
	levels := make([][]blobs.Hash, 0, 1+len(m.Hashes))
	levels = append(levels, m.Data)
	levels = append(levels, m.Hashes...)
	roots := make([]blobs.Hash, len(levels))
	for i, level := range levels {
		root, err := storeLevel(ctx, s, level)
		if err != nil {
			return blobs.Hash{}, err
		}
		roots[i] = root
	}
	return blobs.WriteBlob(ctx, s, blobs.NewHashSequence(roots).Bytes())
}

func (m *Manifest) check() error {
	if m.Size < 0 {
		return fmt.Errorf("sumdbiroh: negative manifest size %d", m.Size)
	}
	if got, want := int64(len(m.Data)), tileCount(m.Size, DataLevel); got != want {
		return fmt.Errorf("sumdbiroh: manifest of size %d holds %d data tiles, want %d", m.Size, got, want)
	}
	levels := hashLevels(m.Size)
	if len(m.Hashes) != len(levels) {
		return fmt.Errorf("sumdbiroh: manifest of size %d holds %d hash levels, want %d", m.Size, len(m.Hashes), len(levels))
	}
	for _, l := range levels {
		if got, want := int64(len(m.Hashes[l])), tileCount(m.Size, l); got != want {
			return fmt.Errorf("sumdbiroh: manifest of size %d holds %d tiles at level %d, want %d", m.Size, got, l, want)
		}
	}
	return nil
}

func storeLevel(ctx context.Context, s blobs.Sink, level []blobs.Hash) (blobs.Hash, error) {
	chunks := make([]blobs.Hash, 0, (len(level)+ChunkSize-1)/ChunkSize)
	for i := 0; i < len(level); i += ChunkSize {
		chunk, err := blobs.WriteBlob(ctx, s, blobs.NewHashSequence(level[i:min(i+ChunkSize, len(level))]).Bytes())
		if err != nil {
			return blobs.Hash{}, fmt.Errorf("sumdbiroh: store manifest chunk: %w", err)
		}
		chunks = append(chunks, chunk)
	}
	root, err := blobs.WriteBlob(ctx, s, blobs.NewHashSequence(chunks).Bytes())
	if err != nil {
		return blobs.Hash{}, fmt.Errorf("sumdbiroh: store level manifest: %w", err)
	}
	return root, nil
}

// Index resolves sumdb tile coordinates to content-addressed blob bytes
// through a Manifest root. It caches level and chunk hash sequences; tile
// payloads are fetched on demand via get. An Index is safe for concurrent use.
type Index struct {
	root blobs.Hash
	size int64
	get  BlobGetter

	mu     sync.Mutex
	levels []blobs.Hash
	chunks map[blobs.Hash][]blobs.Hash
}

// OpenIndex opens the manifest rooted at root for a tree of size n, reading
// blobs with get.
func OpenIndex(ctx context.Context, get BlobGetter, root blobs.Hash, n int64) (*Index, error) {
	if get == nil {
		return nil, fmt.Errorf("sumdbiroh: nil blob getter")
	}
	ix := &Index{
		root:   root,
		size:   n,
		get:    get,
		chunks: make(map[blobs.Hash][]blobs.Hash),
	}
	levels, err := ix.sequence(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("sumdbiroh: open manifest %v: %w", root, err)
	}
	want := 1 + len(hashLevels(n))
	if len(levels) != want {
		return nil, fmt.Errorf("sumdbiroh: manifest %v has %d levels, want %d for tree size %d", root, len(levels), want, n)
	}
	ix.levels = levels
	return ix, nil
}

// Root returns the manifest root hash.
func (ix *Index) Root() blobs.Hash { return ix.root }

// Size returns the tree size described by the manifest.
func (ix *Index) Size() int64 { return ix.size }

// TileHash returns the blob hash of tile t in the manifest.
func (ix *Index) TileHash(ctx context.Context, t tlog.Tile) (blobs.Hash, error) {
	if t.H != TileHeight {
		return blobs.Hash{}, fmt.Errorf("%w: unsupported tile height %d", ErrNotFound, t.H)
	}
	var levelIdx int
	if t.L == DataLevel {
		levelIdx = 0
	} else if t.L >= 0 && 1+t.L < len(ix.levels) {
		levelIdx = 1 + t.L
	} else {
		return blobs.Hash{}, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	if t.N < 0 || t.N >= tileCount(ix.size, t.L) {
		return blobs.Hash{}, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	maxW := tileWidthAt(ix.size, t.L, t.N)
	if t.W <= 0 || t.W > maxW {
		return blobs.Hash{}, fmt.Errorf("%w: tile %s width %d > %d", ErrNotFound, TilePath(t), t.W, maxW)
	}
	chunkRoots, err := ix.sequence(ctx, ix.levels[levelIdx])
	if err != nil {
		return blobs.Hash{}, err
	}
	chunkIdx := int(t.N / ChunkSize)
	if chunkIdx < 0 || chunkIdx >= len(chunkRoots) {
		return blobs.Hash{}, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	entries, err := ix.sequence(ctx, chunkRoots[chunkIdx])
	if err != nil {
		return blobs.Hash{}, err
	}
	offset := int(t.N % ChunkSize)
	if offset < 0 || offset >= len(entries) {
		return blobs.Hash{}, fmt.Errorf("%w: tile %s", ErrNotFound, TilePath(t))
	}
	return entries[offset], nil
}

// Tile fetches the bytes of tile t through the manifest. If t requests a
// partial prefix of a wider stored tile, Tile slices the prefix.
func (ix *Index) Tile(ctx context.Context, t tlog.Tile) ([]byte, error) {
	hash, err := ix.TileHash(ctx, t)
	if err != nil {
		return nil, err
	}
	data, err := ix.get(ctx, hash)
	if err != nil {
		return nil, err
	}
	return sliceTile(t, data)
}

func (ix *Index) sequence(ctx context.Context, hash blobs.Hash) ([]blobs.Hash, error) {
	ix.mu.Lock()
	cached, ok := ix.chunks[hash]
	ix.mu.Unlock()
	if ok {
		return cached, nil
	}
	data, err := ix.get(ctx, hash)
	if err != nil {
		return nil, err
	}
	seq, err := blobs.ParseHashSequence(data)
	if err != nil {
		return nil, err
	}
	hashes := seq.Hashes()
	ix.mu.Lock()
	ix.chunks[hash] = hashes
	ix.mu.Unlock()
	return hashes, nil
}

// sliceTile slices data to match the requested width t.W when data holds a
// wider tile (e.g. a full tile serving a partial tile request).
func sliceTile(t tlog.Tile, data []byte) ([]byte, error) {
	if t.L == DataLevel {
		recs, err := ParseDataTile(data)
		if err != nil {
			return nil, err
		}
		if len(recs) < t.W {
			return nil, fmt.Errorf("sumdbiroh: data tile %s holds %d records, want at least %d", TilePath(t), len(recs), t.W)
		}
		if len(recs) == t.W {
			return data, nil
		}
		return FormatDataTile(recs[:t.W]), nil
	}
	want := t.W * tlog.HashSize
	if len(data) < want {
		return nil, fmt.Errorf("sumdbiroh: hash tile %s is %d bytes, want at least %d", TilePath(t), len(data), want)
	}
	return data[:want], nil
}
