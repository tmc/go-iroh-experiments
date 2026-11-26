package torrentiroh

import (
	"bytes"
	"encoding/binary"
	"slices"
	"testing"

	"github.com/tmc/go-iroh/blobs"
)

// testFile returns a manifest entry for content split at pieceSize.
func testFile(t *testing.T, path string, mode uint16, content []byte, pieceSize uint32) File {
	t.Helper()
	f := File{Path: path, Mode: mode, Size: uint64(len(content)), Hash: blobs.NewHash(content)}
	for off := 0; off < len(content); off += int(pieceSize) {
		end := min(off+int(pieceSize), len(content))
		f.Pieces = append(f.Pieces, blobs.NewHash(content[off:end]))
	}
	if len(content) == 0 {
		f.Hash = blobs.EmptyHash
	}
	return f
}

// testContent returns n bytes that differ from piece to piece, so a test that
// swaps two pieces actually changes the content.
func testContent(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(i) ^ byte(i>>8) ^ byte(i>>16)
	}
	return b
}

// twoFileManifest is the fixture most tests start from: one short file and one
// spanning three pieces, at the smallest legal piece size.
func twoFileManifest(t *testing.T) (Manifest, map[string][]byte) {
	t.Helper()
	small := []byte("hello, torrent")
	large := testContent(MinPieceSize*2 + 56)
	files := []File{
		testFile(t, "dir/large.bin", ModeRegular, large, MinPieceSize),
		testFile(t, "small.txt", ModeExecutable, small, MinPieceSize),
	}
	m, err := NewManifest(MinPieceSize, files)
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	return m, map[string][]byte{"dir/large.bin": large, "small.txt": small}
}

func TestManifestRoundTrip(t *testing.T) {
	m, _ := twoFileManifest(t)
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	got, err := ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	again, err := got.MarshalBinary()
	if err != nil {
		t.Fatalf("re-marshal: %v", err)
	}
	if !bytes.Equal(data, again) {
		t.Fatalf("re-encoding a parsed manifest changed %d bytes", len(data))
	}
	if got.PieceCount() != m.PieceCount() {
		t.Errorf("PieceCount = %d, want %d", got.PieceCount(), m.PieceCount())
	}
	if got.TotalSize != m.TotalSize {
		t.Errorf("TotalSize = %d, want %d", got.TotalSize, m.TotalSize)
	}
}

// TestManifestIndependentOfInputOrder checks that the torrent ID depends on
// the tree and nothing else: the order files were listed in and any timestamp
// or ownership on disk are invisible to it.
func TestManifestIndependentOfInputOrder(t *testing.T) {
	m, _ := twoFileManifest(t)
	reversed := slices.Clone(m.Files)
	slices.Reverse(reversed)
	other, err := NewManifest(m.PieceSize, reversed)
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	id, err := m.ID()
	if err != nil {
		t.Fatal(err)
	}
	otherID, err := other.ID()
	if err != nil {
		t.Fatal(err)
	}
	if id != otherID {
		t.Fatalf("input order changed the torrent ID: %v then %v", id, otherID)
	}
}

// TestManifestIDSensitivity checks that everything the manifest claims is
// covered by the torrent ID.
func TestManifestIDSensitivity(t *testing.T) {
	base, content := twoFileManifest(t)
	baseID, err := base.ID()
	if err != nil {
		t.Fatal(err)
	}
	large := content["dir/large.bin"]

	tests := []struct {
		name  string
		build func() (Manifest, error)
	}{
		{"changed path", func() (Manifest, error) {
			files := cloneFiles(base.Files)
			files[0].Path = "dir/other.bin"
			return NewManifest(base.PieceSize, files)
		}},
		{"changed mode", func() (Manifest, error) {
			files := cloneFiles(base.Files)
			files[0].Mode = ModeExecutable
			return NewManifest(base.PieceSize, files)
		}},
		{"changed byte", func() (Manifest, error) {
			altered := slices.Clone(large)
			altered[0] ^= 1
			files := cloneFiles(base.Files)
			files[0] = testFile(t, "dir/large.bin", ModeRegular, altered, base.PieceSize)
			return NewManifest(base.PieceSize, files)
		}},
		{"changed piece size", func() (Manifest, error) {
			files := []File{
				testFile(t, "dir/large.bin", ModeRegular, large, MinPieceSize*2),
				testFile(t, "small.txt", ModeExecutable, content["small.txt"], MinPieceSize*2),
			}
			return NewManifest(MinPieceSize*2, files)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m, err := tt.build()
			if err != nil {
				t.Fatalf("build: %v", err)
			}
			id, err := m.ID()
			if err != nil {
				t.Fatal(err)
			}
			if id == baseID {
				t.Fatalf("%s did not change the torrent ID", tt.name)
			}
		})
	}
}

// TestManifestPieceOrderMatters checks that swapping two pieces of a file
// changes the torrent ID even though the set of pieces is unchanged.
func TestManifestPieceOrderMatters(t *testing.T) {
	base, _ := twoFileManifest(t)
	files := cloneFiles(base.Files)
	files[0].Pieces[0], files[0].Pieces[1] = files[0].Pieces[1], files[0].Pieces[0]
	m := Manifest{PieceSize: base.PieceSize, Files: files, TotalSize: base.TotalSize, CollectionRoot: base.CollectionRoot}
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatalf("MarshalBinary: %v", err)
	}
	orig, err := base.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(data, orig) {
		t.Fatal("swapping two pieces did not change the manifest bytes")
	}
}

func cloneFiles(files []File) []File {
	out := slices.Clone(files)
	for i := range out {
		out[i].Pieces = slices.Clone(out[i].Pieces)
	}
	return out
}

// TestParseManifestRejects covers noncanonical and inconsistent encodings. In
// every case the manifest must be refused before anything is allocated for the
// content it claims.
func TestParseManifestRejects(t *testing.T) {
	base, _ := twoFileManifest(t)
	good, err := base.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func([]byte) []byte
	}{
		{"unknown version", func(b []byte) []byte { c := slices.Clone(b); c[0] = 2; return c }},
		{"truncated", func(b []byte) []byte { return b[:len(b)-1] }},
		{"trailing bytes", func(b []byte) []byte { return append(slices.Clone(b), 0) }},
		{"piece size not a power of two", func(b []byte) []byte {
			c := slices.Clone(b)
			binary.BigEndian.PutUint32(c[1:5], MinPieceSize+1)
			return c
		}},
		{"piece size below the minimum", func(b []byte) []byte {
			c := slices.Clone(b)
			binary.BigEndian.PutUint32(c[1:5], 1<<10)
			return c
		}},
		{"wrong collection root", func(b []byte) []byte {
			c := slices.Clone(b)
			c[5] ^= 0xff
			return c
		}},
		{"wrong total size", func(b []byte) []byte {
			c := slices.Clone(b)
			binary.BigEndian.PutUint64(c[37:45], 1)
			return c
		}},
		{"absurd file count", func(b []byte) []byte {
			c := slices.Clone(b)
			binary.BigEndian.PutUint32(c[45:49], MaxManifestFiles+1)
			return c
		}},
		{"absurd piece count", func(b []byte) []byte {
			// The first file's piece count sits after the file count, path
			// length, path, mode, size, and hash.
			c := slices.Clone(b)
			off := 49
			pathLen := int(binary.BigEndian.Uint16(c[off : off+2]))
			off += 2 + pathLen + 2 + 8 + blobs.HashSize
			binary.BigEndian.PutUint32(c[off:off+4], MaxManifestPieces+1)
			return c
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseManifest(tt.mutate(good)); err == nil {
				t.Fatalf("ParseManifest accepted a manifest with %s", tt.name)
			}
		})
	}
}

// TestManifestRejectsInconsistentFiles covers the checks that a manifest's
// derived quantities must agree with its files.
func TestManifestRejectsInconsistentFiles(t *testing.T) {
	content := testContent(MinPieceSize + 1)
	valid := testFile(t, "a.bin", ModeRegular, content, MinPieceSize)

	tests := []struct {
		name string
		file File
	}{
		{"too few pieces", File{Path: "a.bin", Mode: ModeRegular, Size: valid.Size, Hash: valid.Hash, Pieces: valid.Pieces[:1]}},
		{"too many pieces", File{Path: "a.bin", Mode: ModeRegular, Size: valid.Size, Hash: valid.Hash, Pieces: append(slices.Clone(valid.Pieces), valid.Pieces[0])}},
		{"illegal mode", File{Path: "a.bin", Mode: 0o600, Size: valid.Size, Hash: valid.Hash, Pieces: valid.Pieces}},
		{"empty file with content hash", File{Path: "a.bin", Mode: ModeRegular, Size: 0, Hash: valid.Hash}},
		{"nonempty file with empty hash", File{Path: "a.bin", Mode: ModeRegular, Size: valid.Size, Hash: blobs.EmptyHash, Pieces: valid.Pieces}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := NewManifest(MinPieceSize, []File{tt.file}); err == nil {
				t.Fatalf("NewManifest accepted a file with %s", tt.name)
			}
		})
	}
}

// TestManifestSinglePieceFileHash checks the rule that a one-piece file's
// piece hash is its file hash: without it a manifest could name a file whose
// pieces assemble to different bytes than it advertises.
func TestManifestSinglePieceFileHash(t *testing.T) {
	content := []byte("one piece")
	f := testFile(t, "a.bin", ModeRegular, content, MinPieceSize)
	f.Pieces[0] = blobs.NewHash([]byte("something else"))
	if _, err := NewManifest(MinPieceSize, []File{f}); err == nil {
		t.Fatal("NewManifest accepted a one-piece file whose piece is not the file")
	}
}

// TestManifestEmptyFile checks that a zero-length file is representable and
// carries no pieces.
func TestManifestEmptyFile(t *testing.T) {
	m, err := NewManifest(MinPieceSize, []File{testFile(t, "empty", ModeRegular, nil, MinPieceSize)})
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	if m.PieceCount() != 0 {
		t.Fatalf("PieceCount = %d, want 0", m.PieceCount())
	}
	if m.Files[0].Hash != blobs.EmptyHash {
		t.Fatalf("empty file hash = %v, want the empty hash", m.Files[0].Hash)
	}
}

// TestManifestPieceLengths checks the offsets and lengths the assembler relies
// on, including the short final piece.
func TestManifestPieceLengths(t *testing.T) {
	content := testContent(MinPieceSize*2 + 13)
	m, err := NewManifest(MinPieceSize, []File{testFile(t, "a.bin", ModeRegular, content, MinPieceSize)})
	if err != nil {
		t.Fatal(err)
	}
	refs := m.Pieces()
	if len(refs) != 3 {
		t.Fatalf("got %d pieces, want 3", len(refs))
	}
	want := []uint64{MinPieceSize, MinPieceSize, 13}
	for i, ref := range refs {
		if ref.Length != want[i] {
			t.Errorf("piece %d length = %d, want %d", i, ref.Length, want[i])
		}
		if ref.Offset != uint64(i)*MinPieceSize {
			t.Errorf("piece %d offset = %d, want %d", i, ref.Offset, uint64(i)*MinPieceSize)
		}
	}
}
