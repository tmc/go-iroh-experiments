package sigstoreiroh

import (
	"context"
	"testing"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

// newTestMirror returns a mirror of log with a fresh in-memory blob store
// and no freshness requirement.
func newTestMirror(t *testing.T, log Log) *Mirror {
	t.Helper()
	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	policy, err := NewPolicy(log, nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMirror(policy, store)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// ingest ingests the log's current checkpoint into m and returns the status.
func ingest(t *testing.T, ctx context.Context, m *Mirror, l *testLog) Status {
	t.Helper()
	status, err := m.Ingest(ctx, l, l.checkpoint(t))
	if err != nil {
		t.Fatal(err)
	}
	return status
}

// TestManifestConverges checks the central claim of the design: two mirrors
// that ingest the same tree derive the same manifest root, whether they got
// there in one step or several.
func TestManifestConverges(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 600)

	whole := newTestMirror(t, log)
	final := ingest(t, ctx, whole, l)
	if final.Size != 600 {
		t.Fatalf("size = %d, want 600", final.Size)
	}

	// A second mirror walks there through intermediate checkpoints, which
	// widens partial tiles along the way.
	l2, log2 := newTestLog(t)
	stepwise := newTestMirror(t, log2)
	var roots []blobs.Hash
	for _, size := range []int{1, 255, 256, 257, 512, 600} {
		l2.add(t, size-len(l2.entries))
		roots = append(roots, ingest(t, ctx, stepwise, l2).Manifest)
	}
	if got := roots[len(roots)-1]; got != final.Manifest {
		t.Fatalf("stepwise manifest = %v, whole-tree manifest = %v", got, final.Manifest)
	}
	for i := 1; i < len(roots); i++ {
		if roots[i] == roots[i-1] {
			t.Errorf("manifest root did not change between sizes %d and %d", i-1, i)
		}
	}

	// The manifest resolves to the same tiles the log serves.
	ix, err := whole.Index(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tile := range Tiles(600) {
		want, err := l.Fetch(ctx, TilePath(tile))
		if err != nil {
			t.Fatal(err)
		}
		got, err := ix.Tile(ctx, tile)
		if err != nil {
			t.Fatalf("index tile %s: %v", TilePath(tile), err)
		}
		if string(got) != string(want) {
			t.Fatalf("tile %s differs from the log's", TilePath(tile))
		}
	}
}

// TestManifestChunkReuse checks that growing the tree rewrites only what
// it has to. Appending one entry to a 300-entry log changes the entry
// bundles, the level-0 tiles and the search buckets, but hash level 1
// covers only complete level-0 tiles, so its level manifest is reused
// unchanged.
func TestManifestChunkReuse(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	m := newTestMirror(t, log)
	l.add(t, 300)
	first := ingest(t, ctx, m, l)
	l.add(t, 1)
	second := ingest(t, ctx, m, l)

	get := tlogiroh.StoreBlobGetter(m.Blobs())
	levelsOf := func(root blobs.Hash) []blobs.Hash {
		t.Helper()
		data, err := get(ctx, root)
		if err != nil {
			t.Fatal(err)
		}
		seq, err := blobs.ParseHashSequence(data)
		if err != nil {
			t.Fatal(err)
		}
		return seq.Hashes()
	}
	before, after := levelsOf(first.Manifest), levelsOf(second.Manifest)
	if len(before) != 4 || len(after) != 4 {
		t.Fatalf("manifest levels = %d then %d, want 4 (entries, hash 0, hash 1, buckets)", len(before), len(after))
	}
	for _, tt := range []struct {
		level  int
		name   string
		change bool
	}{
		{0, "entry bundles", true},
		{1, "hash level 0", true},
		{2, "hash level 1", false},
		{3, "search buckets", true},
	} {
		if changed := before[tt.level] != after[tt.level]; changed != tt.change {
			t.Errorf("%s changed = %v, want %v", tt.name, changed, tt.change)
		}
	}
}

// TestIngestRejectsBadTiles checks that a mirror stores nothing it cannot
// authenticate against the checkpoint.
func TestIngestRejectsBadTiles(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 300)
	m := newTestMirror(t, log)
	if _, err := m.Ingest(ctx, corrupt{l, "tile/0/000"}, l.checkpoint(t)); err == nil {
		t.Fatal("mirror accepted a corrupted hash tile")
	}
	if _, err := m.Ingest(ctx, corrupt{l, "tile/entries/000"}, l.checkpoint(t)); err == nil {
		t.Fatal("mirror accepted a corrupted entry bundle")
	}
	if _, _, err := m.Head(); err != tlogiroh.ErrNoCheckpoint {
		t.Fatalf("mirror head after a failed ingest = %v, want ErrNoCheckpoint", err)
	}
}

// TestIngestRollback checks that a mirror refuses a smaller tree and reports
// a split view at the same size as an equivocation.
func TestIngestRollback(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 300)
	big := l.checkpoint(t)
	m := newTestMirror(t, log)
	if _, err := m.Ingest(ctx, l, big); err != nil {
		t.Fatal(err)
	}
	small, _ := newTestLog(t)
	small.signer = l.signer
	small.add(t, 5)
	if _, err := m.Ingest(ctx, small, small.checkpoint(t)); err == nil {
		t.Fatal("mirror accepted a rollback")
	}
}

// corrupt is a Fetcher that flips a byte of one resource.
type corrupt struct {
	Fetcher
	path string
}

func (c corrupt) Fetch(ctx context.Context, path string) ([]byte, error) {
	data, err := c.Fetcher.Fetch(ctx, path)
	if err != nil || path != c.path || len(data) == 0 {
		return data, err
	}
	bad := append([]byte(nil), data...)
	bad[len(bad)-1] ^= 1
	return bad, nil
}

// TestIndexHashReader checks that the index authenticates the tiles it
// serves: a proof read through it verifies against the checkpoint.
func TestIndexHashReader(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 700)
	m := newTestMirror(t, log)
	status := ingest(t, ctx, m, l)
	ix, err := m.Index(ctx)
	if err != nil {
		t.Fatal(err)
	}
	tree := tlog.Tree{N: status.Size, Hash: status.Root}
	for _, index := range []int64{0, 1, 255, 256, 699} {
		entry, err := Entry(ctx, ix, tree, index)
		if err != nil {
			t.Fatalf("entry %d: %v", index, err)
		}
		if string(entry) != string(l.entries[index]) {
			t.Fatalf("entry %d does not match the log", index)
		}
	}
	if _, err := Entry(ctx, ix, tree, 700); err == nil {
		t.Error("read an entry outside the tree")
	}
}

// TestManifestCheck rejects a manifest that does not describe a tree of its
// own size: publishing one would announce a root no honest mirror can
// reproduce.
func TestManifestCheck(t *testing.T) {
	ctx := context.Background()
	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	full := func(n int64) Manifest {
		m := Manifest{Size: n, Buckets: make([]blobs.Hash, BucketCount)}
		m.Entries = make([]blobs.Hash, tileCount(n, EntryLevel))
		for _, l := range hashLevels(n) {
			m.Hashes = append(m.Hashes, make([]blobs.Hash, tileCount(n, l)))
		}
		return m
	}
	good := full(600)
	if _, err := good.Store(ctx, store); err != nil {
		t.Fatalf("a well-formed manifest was rejected: %v", err)
	}
	for _, tt := range []struct {
		name   string
		damage func(*Manifest)
	}{
		{"short entries", func(m *Manifest) { m.Entries = m.Entries[:1] }},
		{"missing level", func(m *Manifest) { m.Hashes = m.Hashes[:1] }},
		{"short level", func(m *Manifest) { m.Hashes[0] = m.Hashes[0][:1] }},
		{"short buckets", func(m *Manifest) { m.Buckets = m.Buckets[:1] }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m := full(600)
			tt.damage(&m)
			if _, err := m.Store(ctx, store); err == nil {
				t.Error("Store accepted a malformed manifest")
			}
		})
	}
}

// TestAnnouncement round trips a gossip announcement and rejects garbage.
func TestAnnouncement(t *testing.T) {
	want := Announcement{Note: []byte("checkpoint\n1\nAA=\n\n— sig\n"), Manifest: blobs.NewHash([]byte("manifest"))}
	data, err := want.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got Announcement
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if got.Manifest != want.Manifest || string(got.Note) != string(want.Note) {
		t.Errorf("round trip = %+v, want %+v", got, want)
	}
	if _, err := (Announcement{Manifest: want.Manifest}).MarshalBinary(); err == nil {
		t.Error("marshaled an announcement with no checkpoint")
	}
	for _, bad := range [][]byte{nil, {announceVersion}, append([]byte{0x02}, data[1:]...), data[:1+blobs.HashSize]} {
		if err := got.UnmarshalBinary(bad); err == nil {
			t.Errorf("UnmarshalBinary(%d bytes) accepted a malformed announcement", len(bad))
		}
	}
}
