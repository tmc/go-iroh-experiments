package sigstoreiroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/mod/sumdb/tlog"
)

// TileHeight is the height of tlog-tiles tiles: a full tile holds 256
// hashes or 256 entries.
const TileHeight = 8

// tileWidth is the number of hashes or entries in a full tile.
const tileWidth = 1 << TileHeight

// EntryLevel is the [tlog.Tile] level of an entry bundle. It matches the
// level [golang.org/x/mod/sumdb/tlog] uses for record data, so entry
// bundles and hash tiles share one Tile type.
const EntryLevel = -1

// TilePath returns the tlog-tiles resource path of t, without a leading
// slash: "tile/<L>/<N>" for hash tiles, "tile/entries/<N>" for entry
// bundles, with a ".p/<W>" suffix on partial tiles. N is encoded into
// zero-padded three-digit path elements, all but the last prefixed with
// "x", so tile 1234067 is "x001/x234/067".
//
// The path differs from [tlog.Tile.Path], which encodes the sumdb layout:
// tlog-tiles has no height element and names the entry level "entries".
func TilePath(t tlog.Tile) string {
	level := strconv.Itoa(t.L)
	if t.L == EntryLevel {
		level = "entries"
	}
	suffix := ""
	if t.W != tileWidth {
		suffix = ".p/" + strconv.Itoa(t.W)
	}
	return "tile/" + level + "/" + pathIndex(t.N) + suffix
}

// pathIndex encodes n as tlog-tiles path elements.
func pathIndex(n int64) string {
	s := fmt.Sprintf("%03d", n%1000)
	for n >= 1000 {
		n /= 1000
		s = fmt.Sprintf("x%03d/%s", n%1000, s)
	}
	return s
}

// ParseTilePath parses a tlog-tiles resource path, with or without a
// leading slash, into a tile of height [TileHeight].
func ParseTilePath(path string) (tlog.Tile, error) {
	rest, ok := strings.CutPrefix(strings.TrimPrefix(path, "/"), "tile/")
	if !ok {
		return tlog.Tile{}, fmt.Errorf("sigstoreiroh: malformed tile path %q", path)
	}
	level, rest, ok := strings.Cut(rest, "/")
	if !ok {
		return tlog.Tile{}, fmt.Errorf("sigstoreiroh: malformed tile path %q", path)
	}
	t := tlog.Tile{H: TileHeight, W: tileWidth}
	if level == "entries" {
		t.L = EntryLevel
	} else {
		l, err := strconv.Atoi(level)
		if err != nil || l < 0 || l > 63 || (level != "0" && strings.HasPrefix(level, "0")) {
			return tlog.Tile{}, fmt.Errorf("sigstoreiroh: bad tile level %q", level)
		}
		t.L = l
	}
	if index, width, ok := strings.Cut(rest, ".p/"); ok {
		w, err := strconv.Atoi(width)
		if err != nil || w < 1 || w >= tileWidth || (width != "0" && strings.HasPrefix(width, "0")) {
			return tlog.Tile{}, fmt.Errorf("sigstoreiroh: bad partial tile width %q", width)
		}
		t.W = w
		rest = index
	}
	n, err := parsePathIndex(rest)
	if err != nil {
		return tlog.Tile{}, err
	}
	t.N = n
	return t, nil
}

// parsePathIndex decodes the zero-padded three-digit path elements of a
// tile index.
func parsePathIndex(s string) (int64, error) {
	elems := strings.Split(s, "/")
	var n int64
	for i, e := range elems {
		if i < len(elems)-1 {
			var ok bool
			if e, ok = strings.CutPrefix(e, "x"); !ok {
				return 0, fmt.Errorf("sigstoreiroh: tile index element %q missing x prefix", elems[i])
			}
		}
		if len(e) != 3 {
			return 0, fmt.Errorf("sigstoreiroh: tile index element %q is not three digits", elems[i])
		}
		v, err := strconv.Atoi(e)
		if err != nil {
			return 0, fmt.Errorf("sigstoreiroh: bad tile index element %q", elems[i])
		}
		n = n*1000 + int64(v)
	}
	if pathIndex(n) != s {
		return 0, fmt.Errorf("sigstoreiroh: tile index %q is not the canonical encoding of %d", s, n)
	}
	return n, nil
}

// Tiles returns every tile a tree of size n is served as: the entry bundles
// first, then the hash tiles from level 0 up. The last tile of each level
// is partial when the level does not divide evenly, and a partial tile is
// never hashed into the level above.
func Tiles(n int64) []tlog.Tile {
	var tiles []tlog.Tile
	for _, l := range append([]int{EntryLevel}, hashLevels(n)...) {
		count := levelCount(n, l)
		for i := int64(0); i < (count+tileWidth-1)/tileWidth; i++ {
			w := tileWidth
			if last := count - i*tileWidth; last < tileWidth {
				w = int(last)
			}
			tiles = append(tiles, tlog.Tile{H: TileHeight, L: l, N: i, W: w})
		}
	}
	return tiles
}

// hashLevels returns the hash tile levels a tree of size n is served at,
// from 0 up. A tree of size zero has none.
func hashLevels(n int64) []int {
	var levels []int
	for l := 0; levelCount(n, l) > 0; l++ {
		levels = append(levels, l)
	}
	return levels
}

// levelCount returns the number of hashes at hash tile level l, or of
// entries at [EntryLevel], in a tree of size n. Hashes at level l cover
// 256**l entries each, and a partial range is not covered at all.
func levelCount(n int64, l int) int64 {
	if l == EntryLevel {
		return n
	}
	return n >> (TileHeight * l)
}

// tileCount returns the number of tiles at level l in a tree of size n.
func tileCount(n int64, l int) int64 {
	return (levelCount(n, l) + tileWidth - 1) / tileWidth
}

// tileWidthAt returns the width of tile i at level l in a tree of size n,
// or zero if the tile does not exist.
func tileWidthAt(n int64, l int, i int64) int {
	count := levelCount(n, l)
	if i < 0 || i >= (count+tileWidth-1)/tileWidth {
		return 0
	}
	if w := count - i*tileWidth; w < tileWidth {
		return int(w)
	}
	return tileWidth
}

// ErrShortBundle reports an entry bundle that ends inside a length prefix
// or an entry.
var ErrShortBundle = errors.New("sigstoreiroh: truncated entry bundle")

// SplitBundle splits an entry bundle into its entries. Entry bundles are
// sequences of big-endian uint16 length-prefixed entries.
func SplitBundle(bundle []byte) ([][]byte, error) {
	var entries [][]byte
	for len(bundle) > 0 {
		if len(bundle) < 2 {
			return nil, ErrShortBundle
		}
		n := int(binary.BigEndian.Uint16(bundle))
		if len(bundle) < 2+n {
			return nil, ErrShortBundle
		}
		entries = append(entries, bundle[2:2+n])
		bundle = bundle[2+n:]
	}
	return entries, nil
}

// AppendEntry appends entry to an entry bundle. An entry longer than 65535
// bytes cannot be framed.
func AppendEntry(bundle, entry []byte) ([]byte, error) {
	if len(entry) > 1<<16-1 {
		return nil, fmt.Errorf("sigstoreiroh: entry of %d bytes exceeds the bundle framing limit", len(entry))
	}
	bundle = binary.BigEndian.AppendUint16(bundle, uint16(len(entry)))
	return append(bundle, entry...), nil
}

// BundleLeafHashes returns the RFC 6962 leaf hashes of the entries in an
// entry bundle. They are the hashes of the corresponding level-0 tile.
func BundleLeafHashes(bundle []byte) ([]tlog.Hash, error) {
	entries, err := SplitBundle(bundle)
	if err != nil {
		return nil, err
	}
	hashes := make([]tlog.Hash, len(entries))
	for i, e := range entries {
		hashes[i] = tlog.RecordHash(e)
	}
	return hashes, nil
}

// tileHashes splits verified hash tile data into its hashes.
func tileHashes(data []byte) ([]tlog.Hash, error) {
	if len(data)%tlog.HashSize != 0 {
		return nil, fmt.Errorf("sigstoreiroh: hash tile of %d bytes is not a multiple of %d", len(data), tlog.HashSize)
	}
	hashes := make([]tlog.Hash, len(data)/tlog.HashSize)
	for i := range hashes {
		copy(hashes[i][:], data[i*tlog.HashSize:])
	}
	return hashes, nil
}
