package torrentiroh

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/tmc/go-iroh/blobs"
)

// TestManifestRejectsUnsafePaths covers the paths a manifest may not name.
// These are rejected when the manifest is parsed, before any directory is
// created, because a path that cannot be materialized safely should never
// reach the filesystem code at all.
func TestManifestRejectsUnsafePaths(t *testing.T) {
	body := []byte("body")
	tests := []struct {
		name string
		path string
	}{
		{"absolute", "/etc/passwd"},
		{"parent escape", "../outside"},
		{"parent element", "a/../../outside"},
		{"empty element", "a//b"},
		{"trailing slash", "a/"},
		{"dot", "."},
		{"dot element", "a/./b"},
		{"empty", ""},
		{"nul", "a\x00b"},
		{"backslash", `a\b`},
		{"invalid utf-8", "a\xffb"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := File{Path: tt.path, Mode: ModeRegular, Size: uint64(len(body)), Hash: blobs.NewHash(body), Pieces: []blobs.Hash{blobs.NewHash(body)}}
			if _, err := NewManifest(MinPieceSize, []File{f}); err == nil {
				t.Fatalf("NewManifest accepted path %q", tt.path)
			}
		})
	}
}

// TestManifestRejectsDuplicatePaths checks that two entries for one path are
// refused rather than resolved by an arbitrary rule.
func TestManifestRejectsDuplicatePaths(t *testing.T) {
	body := []byte("body")
	f := File{Path: "a.txt", Mode: ModeRegular, Size: uint64(len(body)), Hash: blobs.NewHash(body), Pieces: []blobs.Hash{blobs.NewHash(body)}}
	if _, err := NewManifest(MinPieceSize, []File{f, f}); err == nil {
		t.Fatal("NewManifest accepted a duplicate path")
	}
}

// TestParseManifestBomb checks that a small manifest claiming an enormous
// piece list is refused before the list is allocated.
func TestParseManifestBomb(t *testing.T) {
	body := []byte("body")
	m, err := NewManifest(MinPieceSize, []File{{
		Path: "a.txt", Mode: ModeRegular, Size: uint64(len(body)),
		Hash: blobs.NewHash(body), Pieces: []blobs.Hash{blobs.NewHash(body)},
	}})
	if err != nil {
		t.Fatal(err)
	}
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite the file's piece count to claim four million pieces in a
	// manifest that is a hundred bytes long.
	off := 49
	pathLen := int(binary.BigEndian.Uint16(data[off : off+2]))
	off += 2 + pathLen + 2 + 8 + blobs.HashSize
	bomb := bytes.Clone(data)
	binary.BigEndian.PutUint32(bomb[off:off+4], MaxManifestPieces)
	if _, err := ParseManifest(bomb); err == nil {
		t.Fatal("ParseManifest accepted a piece-count bomb")
	}
	// The same claim past the structural limit is refused too.
	binary.BigEndian.PutUint32(bomb[off:off+4], MaxManifestPieces+1)
	if _, err := ParseManifest(bomb); err == nil {
		t.Fatal("ParseManifest accepted a piece count over the limit")
	}
}

// TestAddRejectsSymlink checks that a symbolic link in an added tree is an
// error, not something silently followed or dropped.
func TestAddRejectsSymlink(t *testing.T) {
	dir := writeTree(t, map[string][]byte{"real.txt": []byte("real")})
	if err := os.Symlink("real.txt", filepath.Join(dir, "link.txt")); err != nil {
		t.Skipf("symlink: %v", err)
	}
	c := newTestClient(t)
	if _, err := c.Add(context.Background(), []string{dir}, AddOptions{}); err == nil {
		t.Fatal("Add accepted a tree containing a symbolic link")
	}
}

// TestAddRejectsDevice checks that a character device is refused.
func TestAddRejectsDevice(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/null")
	}
	c := newTestClient(t)
	if _, err := c.Add(context.Background(), []string{"/dev/null"}, AddOptions{}); err == nil {
		t.Fatal("Add accepted a character device")
	}
}

// TestAddRejectsColliding checks that two arguments mapping to one manifest
// path are refused instead of one silently winning.
func TestAddRejectsColliding(t *testing.T) {
	a := writeTree(t, map[string][]byte{"same.txt": []byte("a")})
	b := writeTree(t, map[string][]byte{"same.txt": []byte("b")})
	c := newTestClient(t)
	_, err := c.Add(context.Background(), []string{filepath.Join(a, "same.txt"), filepath.Join(b, "same.txt")}, AddOptions{})
	if err == nil {
		t.Fatal("Add accepted two files mapping to one manifest path")
	}
}

// TestMaterializeTargetCollision builds a manifest that is internally valid
// but cannot exist on a filesystem, because one path is both a file and a
// directory. The download must fail and leave the destination absent.
func TestMaterializeTargetCollision(t *testing.T) {
	body := []byte("body")
	hash := blobs.NewHash(body)
	files := []File{
		{Path: "a", Mode: ModeRegular, Size: uint64(len(body)), Hash: hash, Pieces: []blobs.Hash{hash}},
		{Path: "a/b", Mode: ModeRegular, Size: uint64(len(body)), Hash: hash, Pieces: []blobs.Hash{hash}},
	}
	m, err := NewManifest(MinPieceSize, files)
	if err != nil {
		t.Fatalf("NewManifest: %v", err)
	}
	c := newTestClient(t)
	id := storeManifest(t, c, m, map[string][]byte{"a": body, "a/b": body})

	dst := filepath.Join(t.TempDir(), "out")
	if err := c.materialize(context.Background(), id, m, dst); err == nil {
		t.Fatal("materialize accepted a manifest whose paths collide")
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after a failed materialization: %v", err)
	}
}

// TestMaterializeMissingPieceLeavesDestinationAbsent checks the same
// guarantee for the ordinary failure: a piece that is not in the store.
func TestMaterializeMissingPieceLeavesDestinationAbsent(t *testing.T) {
	content := testContent(MinPieceSize*2 + 5)
	m, err := NewManifest(MinPieceSize, []File{testFile(t, "a.bin", ModeRegular, content, MinPieceSize)})
	if err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t)
	// Store only the first piece, so assembly fails partway through.
	ctx := context.Background()
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.writeBlob(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.writeBlob(ctx, content[:MinPieceSize]); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "out")
	if err := c.materialize(ctx, id, m, dst); err == nil {
		t.Fatal("materialize succeeded without every piece")
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after a failed materialization: %v", err)
	}
	// No staging directory is left behind either.
	entries, err := os.ReadDir(filepath.Dir(dst))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging left %d entries behind: %v", len(entries), entries)
	}
}

// TestMaterializeRefusesExistingDestination checks that a download never
// overwrites what is already there.
func TestMaterializeRefusesExistingDestination(t *testing.T) {
	content := []byte("hello")
	m, err := NewManifest(MinPieceSize, []File{testFile(t, "a.txt", ModeRegular, content, MinPieceSize)})
	if err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t)
	id := storeManifest(t, c, m, map[string][]byte{"a.txt": content})
	dst := filepath.Join(t.TempDir(), "out")
	if err := os.Mkdir(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := c.materialize(context.Background(), id, m, dst); err == nil {
		t.Fatal("materialize overwrote an existing destination")
	}
}

// TestMaterializeModes checks that the only filesystem metadata reproduced is
// the executable bit, and that it is reproduced.
func TestMaterializeModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no unix file modes")
	}
	plain := []byte("plain")
	script := []byte("#!/bin/sh\necho hi\n")
	m, err := NewManifest(MinPieceSize, []File{
		testFile(t, "bin/run.sh", ModeExecutable, script, MinPieceSize),
		testFile(t, "plain.txt", ModeRegular, plain, MinPieceSize),
	})
	if err != nil {
		t.Fatal(err)
	}
	c := newTestClient(t)
	id := storeManifest(t, c, m, map[string][]byte{"bin/run.sh": script, "plain.txt": plain})
	dst := filepath.Join(t.TempDir(), "out")
	if err := c.materialize(context.Background(), id, m, dst); err != nil {
		t.Fatalf("materialize: %v", err)
	}
	for path, want := range map[string]os.FileMode{"bin/run.sh": ModeExecutable, "plain.txt": ModeRegular} {
		info, err := os.Lstat(filepath.Join(dst, filepath.FromSlash(path)))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s mode = %v, want %v", path, got, want)
		}
	}
	got, err := os.ReadFile(filepath.Join(dst, "plain.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Errorf("plain.txt = %q, want %q", got, plain)
	}
}
