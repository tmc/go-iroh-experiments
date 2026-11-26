package sigstoreiroh

import (
	"context"
	"fmt"
	"sync"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

// ChunkSize is the number of tile hashes in one manifest chunk blob. At
// 4096 a chunk is 128 KB, and successive manifests differ in one chunk per
// level, so the rest are reused by hash.
const ChunkSize = 4096

// BucketCount is the number of search index buckets: a key is filed in the
// bucket named by its first 16 bits.
const BucketCount = 1 << 16

// A Manifest is the derived index of a log at one tree size: the blob hash
// of every tile the log serves at that size, and of every search bucket.
// Two mirrors that ingested the same tree independently hold equal
// manifests, so their roots are equal too.
type Manifest struct {
	Size    int64          // tree size the manifest describes
	Entries []blobs.Hash   // entry bundle blobs, indexed by bundle number
	Hashes  [][]blobs.Hash // Hashes[l][n] is hash tile n at level l
	Buckets []blobs.Hash   // BucketCount search bucket blobs
}

// Store writes the manifest's chunk and level blobs into s and returns the
// manifest root: a hash sequence of level manifests, in order entry
// bundles, hash level 0, hash level 1, ..., search buckets. Each level
// manifest is a hash sequence of chunks of [ChunkSize] tile hashes.
func (m *Manifest) Store(ctx context.Context, s blobs.Sink) (blobs.Hash, error) {
	if err := m.check(); err != nil {
		return blobs.Hash{}, err
	}
	levels := make([][]blobs.Hash, 0, 2+len(m.Hashes))
	levels = append(levels, m.Entries)
	levels = append(levels, m.Hashes...)
	levels = append(levels, m.Buckets)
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

// check reports whether the manifest describes a tree of its own size: a
// manifest that named the wrong number of tiles would give a root no other
// mirror could reproduce.
func (m *Manifest) check() error {
	if got, want := int64(len(m.Entries)), tileCount(m.Size, EntryLevel); got != want {
		return fmt.Errorf("sigstoreiroh: manifest of size %d holds %d entry bundles, want %d", m.Size, got, want)
	}
	levels := hashLevels(m.Size)
	if len(m.Hashes) != len(levels) {
		return fmt.Errorf("sigstoreiroh: manifest of size %d holds %d hash levels, want %d", m.Size, len(m.Hashes), len(levels))
	}
	for _, l := range levels {
		if got, want := int64(len(m.Hashes[l])), tileCount(m.Size, l); got != want {
			return fmt.Errorf("sigstoreiroh: manifest of size %d holds %d tiles at level %d, want %d", m.Size, got, l, want)
		}
	}
	if len(m.Buckets) != BucketCount {
		return fmt.Errorf("sigstoreiroh: manifest holds %d search buckets, want %d", len(m.Buckets), BucketCount)
	}
	return nil
}

// storeLevel writes one level manifest and its chunks.
func storeLevel(ctx context.Context, s blobs.Sink, level []blobs.Hash) (blobs.Hash, error) {
	chunks := make([]blobs.Hash, 0, (len(level)+ChunkSize-1)/ChunkSize)
	for i := 0; i < len(level); i += ChunkSize {
		chunk, err := blobs.WriteBlob(ctx, s, blobs.NewHashSequence(level[i:min(i+ChunkSize, len(level))]).Bytes())
		if err != nil {
			return blobs.Hash{}, fmt.Errorf("sigstoreiroh: store manifest chunk: %w", err)
		}
		chunks = append(chunks, chunk)
	}
	root, err := blobs.WriteBlob(ctx, s, blobs.NewHashSequence(chunks).Bytes())
	if err != nil {
		return blobs.Hash{}, fmt.Errorf("sigstoreiroh: store level manifest: %w", err)
	}
	return root, nil
}

// An Index resolves tile coordinates and search buckets to blob content
// through a manifest root. It caches the level and chunk blobs it reads;
// tile content is not cached. An Index is safe for concurrent use.
type Index struct {
	root blobs.Hash
	size int64
	get  tlogiroh.BlobGetter

	mu     sync.Mutex
	levels []blobs.Hash
	chunks map[blobs.Hash][]blobs.Hash
}

// OpenIndex returns an index over the manifest rooted at root, describing a
// tree of size n, reading blobs with get.
func OpenIndex(ctx context.Context, get tlogiroh.BlobGetter, root blobs.Hash, n int64) (*Index, error) {
	if get == nil {
		return nil, fmt.Errorf("sigstoreiroh: nil blob getter")
	}
	ix := &Index{root: root, size: n, get: get, chunks: make(map[blobs.Hash][]blobs.Hash)}
	levels, err := ix.sequence(ctx, root)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: open manifest %v: %w", root, err)
	}
	if want := 2 + len(hashLevels(n)); len(levels) != want {
		return nil, fmt.Errorf("sigstoreiroh: manifest %v has %d levels, want %d for tree size %d", root, len(levels), want, n)
	}
	ix.levels = levels
	return ix, nil
}

// Root returns the manifest root the index reads.
func (ix *Index) Root() blobs.Hash { return ix.root }

// Size returns the tree size the manifest describes.
func (ix *Index) Size() int64 { return ix.size }

// sequence fetches a blob and parses it as a hash sequence, caching it.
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

// slot returns the hash at position i of the level manifest at position
// level in the manifest.
func (ix *Index) slot(ctx context.Context, level int, i int64) (blobs.Hash, error) {
	if level < 0 || level >= len(ix.levels) {
		return blobs.Hash{}, fmt.Errorf("sigstoreiroh: manifest level %d out of range", level)
	}
	chunks, err := ix.sequence(ctx, ix.levels[level])
	if err != nil {
		return blobs.Hash{}, err
	}
	c, off := i/ChunkSize, i%ChunkSize
	if i < 0 || c >= int64(len(chunks)) {
		return blobs.Hash{}, fmt.Errorf("%w: manifest level %d has no slot %d", ErrNotFound, level, i)
	}
	chunk, err := ix.sequence(ctx, chunks[c])
	if err != nil {
		return blobs.Hash{}, err
	}
	if off >= int64(len(chunk)) {
		return blobs.Hash{}, fmt.Errorf("%w: manifest level %d has no slot %d", ErrNotFound, level, i)
	}
	return chunk[off], nil
}

// TileHash returns the blob hash of tile n at level l, where l is a hash
// tile level or [EntryLevel].
func (ix *Index) TileHash(ctx context.Context, l int, n int64) (blobs.Hash, error) {
	level := l + 1
	if l == EntryLevel {
		level = 0
	}
	return ix.slot(ctx, level, n)
}

// BucketHash returns the blob hash of search bucket i.
func (ix *Index) BucketHash(ctx context.Context, i int) (blobs.Hash, error) {
	if i < 0 || i >= BucketCount {
		return blobs.Hash{}, fmt.Errorf("sigstoreiroh: search bucket %d out of range", i)
	}
	return ix.slot(ctx, len(ix.levels)-1, int64(i))
}

// Tile returns the content of t, which must be the tile the manifest's tree
// size calls for at t's coordinates. The blob is verified against its hash
// by the blob transport, and its length against the tile width here.
func (ix *Index) Tile(ctx context.Context, t tlog.Tile) ([]byte, error) {
	if w := tileWidthAt(ix.size, t.L, t.N); w != t.W {
		return nil, fmt.Errorf("%w: tile %s is width %d in a tree of size %d", ErrNotFound, TilePath(t), w, ix.size)
	}
	hash, err := ix.TileHash(ctx, t.L, t.N)
	if err != nil {
		return nil, err
	}
	data, err := ix.get(ctx, hash)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: get tile %s: %w", TilePath(t), err)
	}
	if t.L != EntryLevel && len(data) != t.W*tlog.HashSize {
		return nil, fmt.Errorf("sigstoreiroh: tile %s is %d bytes, want %d", TilePath(t), len(data), t.W*tlog.HashSize)
	}
	return data, nil
}

// Bucket returns the content of search bucket i.
func (ix *Index) Bucket(ctx context.Context, i int) ([]byte, error) {
	hash, err := ix.BucketHash(ctx, i)
	if err != nil {
		return nil, err
	}
	if hash == blobs.EmptyHash {
		return nil, nil
	}
	return ix.get(ctx, hash)
}

// Fetch implements [Fetcher], resolving tlog-tiles tile paths through the
// manifest. An Index holds no checkpoint, so "checkpoint" is not found.
func (ix *Index) Fetch(ctx context.Context, path string) ([]byte, error) {
	t, err := ParseTilePath(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return ix.Tile(ctx, t)
}

// tileReader adapts an Index to [tlog.TileReader] for one verification
// pass. Tiles are content-addressed, and [tlog.TileHashReader] checks them
// against the tree hash, so SaveTiles has nothing to do.
type tileReader struct {
	ctx   context.Context
	index *Index
}

func (r tileReader) Height() int { return TileHeight }

func (r tileReader) ReadTiles(tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(tiles))
	for i, t := range tiles {
		b, err := r.index.Tile(r.ctx, t)
		if err != nil {
			return nil, err
		}
		data[i] = b
	}
	return data, nil
}

func (r tileReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {}

// HashReader returns a [tlog.HashReader] whose hashes are authenticated
// against tree by the tiles the index resolves.
func (ix *Index) HashReader(ctx context.Context, tree tlog.Tree) tlog.HashReader {
	return tlog.TileHashReader(tree, tileReader{ctx: ctx, index: ix})
}
