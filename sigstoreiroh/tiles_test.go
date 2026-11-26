package sigstoreiroh

import (
	"bytes"
	"os"
	"testing"

	"golang.org/x/mod/sumdb/tlog"
)

func TestTilePath(t *testing.T) {
	tests := []struct {
		name string
		tile tlog.Tile
		path string
	}{
		{"level 0", tlog.Tile{H: 8, L: 0, N: 0, W: 256}, "tile/0/000"},
		{"level 3", tlog.Tile{H: 8, L: 3, N: 7, W: 256}, "tile/3/007"},
		{"partial", tlog.Tile{H: 8, L: 1, N: 4, W: 17}, "tile/1/004.p/17"},
		{"entries", tlog.Tile{H: 8, L: EntryLevel, N: 12, W: 256}, "tile/entries/012"},
		{"partial entries", tlog.Tile{H: 8, L: EntryLevel, N: 12, W: 1}, "tile/entries/012.p/1"},
		{"x form", tlog.Tile{H: 8, L: 0, N: 1234067, W: 256}, "tile/0/x001/x234/067"},
		{"x form partial", tlog.Tile{H: 8, L: 0, N: 1000, W: 255}, "tile/0/x001/000.p/255"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := TilePath(tt.tile); got != tt.path {
				t.Errorf("TilePath(%+v) = %q, want %q", tt.tile, got, tt.path)
			}
			got, err := ParseTilePath(tt.path)
			if err != nil {
				t.Fatalf("ParseTilePath(%q): %v", tt.path, err)
			}
			if got != tt.tile {
				t.Errorf("ParseTilePath(%q) = %+v, want %+v", tt.path, got, tt.tile)
			}
			if got, err := ParseTilePath("/" + tt.path); err != nil || got != tt.tile {
				t.Errorf("ParseTilePath(%q) = %+v, %v", "/"+tt.path, got, err)
			}
		})
	}
}

func TestParseTilePathErrors(t *testing.T) {
	for _, path := range []string{
		"",
		"tile",
		"tile/0",
		"tile/0/1",       // not zero-padded
		"tile/0/0000",    // not three digits
		"tile/0/001/002", // missing x prefix
		"tile/0/x000/001",
		"tile/-1/000",
		"tile/00/000",
		"tile/0/000.p/256", // a full tile has no suffix
		"tile/0/000.p/0",
		"checkpoint",
	} {
		if got, err := ParseTilePath(path); err == nil {
			t.Errorf("ParseTilePath(%q) = %+v, want error", path, got)
		}
	}
}

// TestTiles checks the tile geometry against the worked example in the
// tlog-tiles specification: a tree of size 70,000 is 273 full level-0
// tiles, one partial of width 112, one full level-1 tile, one partial of
// width 17, and one partial level-2 tile of width 1.
func TestTiles(t *testing.T) {
	want := map[int][]int{ // level -> widths of the last two tiles
		0: {256, 112},
		1: {256, 17},
		2: {1},
	}
	counts := map[int]int64{0: 274, 1: 2, 2: 1}
	for l, n := range counts {
		if got := tileCount(70000, l); got != n {
			t.Errorf("tileCount(70000, %d) = %d, want %d", l, got, n)
		}
	}
	if got := len(hashLevels(70000)); got != 3 {
		t.Errorf("hashLevels(70000) = %d levels, want 3", got)
	}
	for l, widths := range want {
		first := counts[l] - int64(len(widths))
		for i, w := range widths {
			if got := tileWidthAt(70000, l, first+int64(i)); got != w {
				t.Errorf("tileWidthAt(70000, %d, %d) = %d, want %d", l, first+int64(i), got, w)
			}
		}
	}
	// A tree of size 256 is one full level-0 tile and a level-1 tile of
	// width 1, so the tree hash is never taken from a partial tile.
	if got, want := len(hashLevels(256)), 2; got != want {
		t.Errorf("hashLevels(256) = %d levels, want %d", got, want)
	}
	if got := tileWidthAt(256, 1, 0); got != 1 {
		t.Errorf("tileWidthAt(256, 1, 0) = %d, want 1", got)
	}
	if got := len(Tiles(0)); got != 0 {
		t.Errorf("Tiles(0) = %d tiles, want 0", got)
	}
	if got, want := len(Tiles(70000)), 274+274+2+1; got != want {
		t.Errorf("Tiles(70000) = %d tiles, want %d", got, want)
	}
}

func TestBundleFraming(t *testing.T) {
	entries := [][]byte{[]byte("one"), nil, bytes.Repeat([]byte("x"), 65535)}
	var bundle []byte
	for _, e := range entries {
		var err error
		if bundle, err = AppendEntry(bundle, e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := SplitBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(entries) {
		t.Fatalf("SplitBundle returned %d entries, want %d", len(got), len(entries))
	}
	for i := range entries {
		if !bytes.Equal(got[i], entries[i]) {
			t.Errorf("entry %d round trip mismatch", i)
		}
	}
	if _, err := AppendEntry(nil, bytes.Repeat([]byte("x"), 65536)); err == nil {
		t.Error("AppendEntry accepted an entry too long to frame")
	}
	for _, short := range [][]byte{{0}, {0, 5}, {0, 5, 'a'}} {
		if _, err := SplitBundle(short); err != ErrShortBundle {
			t.Errorf("SplitBundle(%v) = %v, want ErrShortBundle", short, err)
		}
	}
}

// TestRekorEntryBundle checks the framing and leaf hashing against real
// bytes: the prefix of Rekor's entry bundle 0 in testdata must hash, entry
// by entry, to the first hashes of Rekor's level-0 tile 0.
func TestRekorEntryBundle(t *testing.T) {
	bundle, err := os.ReadFile("testdata/rekor-entries-000.prefix")
	if err != nil {
		t.Fatal(err)
	}
	tile, err := os.ReadFile("testdata/rekor-tile-0-000")
	if err != nil {
		t.Fatal(err)
	}
	leaves, err := BundleLeafHashes(bundle)
	if err != nil {
		t.Fatal(err)
	}
	if len(leaves) == 0 {
		t.Fatal("fixture bundle holds no entries")
	}
	hashes, err := tileHashes(tile)
	if err != nil {
		t.Fatal(err)
	}
	if len(hashes) != tileWidth {
		t.Fatalf("fixture level-0 tile holds %d hashes, want %d", len(hashes), tileWidth)
	}
	for i, leaf := range leaves {
		if leaf != hashes[i] {
			t.Fatalf("entry %d hashes to %v, level-0 tile holds %v", i, leaf, hashes[i])
		}
	}
	t.Logf("verified %d real Rekor entries against level-0 tile 0", len(leaves))
}
