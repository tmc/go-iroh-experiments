package sumdbiroh

import (
	"fmt"
	"strings"

	"golang.org/x/mod/sumdb/tlog"
)

// DataLevel is the tile level for record data tiles in tlog.Tile.
const DataLevel = -1

// TilePath returns the wire path of t without a leading slash,
// e.g. "tile/8/0/000" or "tile/8/data/000.p/42".
func TilePath(t tlog.Tile) string {
	return t.Path()
}

// ParseTilePath parses a sumdb tile path (with or without a leading slash)
// into a tlog.Tile.
func ParseTilePath(path string) (tlog.Tile, error) {
	p := strings.TrimPrefix(path, "/")
	t, err := tlog.ParseTilePath(p)
	if err != nil {
		return tlog.Tile{}, fmt.Errorf("sumdbiroh: parse tile path %q: %w", path, err)
	}
	if t.H != TileHeight {
		return tlog.Tile{}, fmt.Errorf("sumdbiroh: unsupported tile height %d, want %d", t.H, TileHeight)
	}
	return t, nil
}

// hashLevels returns the list of hash tile levels [0, 1, ...] present in a
// tree of size n at TileHeight.
func hashLevels(n int64) []int {
	if n <= 0 {
		return nil
	}
	var levels []int
	for l := 0; ; l++ {
		count := tileCount(n, l)
		if count == 0 {
			break
		}
		levels = append(levels, l)
		if count == 1 && tileWidthAt(n, l, 0) < tileWidth {
			break
		}
		if tileCount(n, l+1) == 0 {
			break
		}
	}
	return levels
}

// tileCount returns the number of tiles at level l (or DataLevel) in a tree of
// size n.
func tileCount(n int64, l int) int64 {
	if n <= 0 {
		return 0
	}
	if l == DataLevel {
		return (n + tileWidth - 1) / tileWidth
	}
	// Each tile at level l covers (tileWidth^(l+1)) leaves, and each hash in
	// a level-l tile covers (tileWidth^l) leaves.
	shift := uint(l * TileHeight)
	if shift >= 63 {
		return 0
	}
	subtrees := n >> shift
	if subtrees == 0 {
		return 0
	}
	return (subtrees + tileWidth - 1) / tileWidth
}

// tileWidthAt returns the width (number of hashes or records, 1..256) of tile
// index i at level l (or DataLevel) in a tree of size n.
func tileWidthAt(n int64, l int, i int64) int {
	if l == DataLevel {
		rem := n - i*tileWidth
		if rem >= tileWidth {
			return tileWidth
		}
		return int(rem)
	}
	shift := uint(l * TileHeight)
	subtrees := n >> shift
	rem := subtrees - i*tileWidth
	if rem >= tileWidth {
		return tileWidth
	}
	return int(rem)
}
