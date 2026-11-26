package goproxyiroh

import (
	"context"
	"errors"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"golang.org/x/mod/module"
)

func TestBundleRoundTrip(t *testing.T) {
	want := Bundle{
		Info: blobs.NewHash([]byte("info")),
		Mod:  blobs.NewHash([]byte("mod")),
		Zip:  blobs.NewHash([]byte("zip")),
	}
	data := want.Bytes()
	if len(data) != bundleLen {
		t.Fatalf("bundle blob is %d bytes, want %d", len(data), bundleLen)
	}
	got, err := ParseBundle(data)
	if err != nil {
		t.Fatalf("ParseBundle: %v", err)
	}
	if got != want {
		t.Errorf("ParseBundle(%v.Bytes()) = %v", want, got)
	}
	for _, which := range []File{Info, Mod, Zip} {
		if got.Hash(which) != want.Hash(which) {
			t.Errorf("Hash(%s) = %v, want %v", which, got.Hash(which), want.Hash(which))
		}
	}
}

func TestParseBundleArity(t *testing.T) {
	hash := blobs.NewHash([]byte("info"))
	tests := []struct {
		name    string
		hashes  []blobs.Hash
		wantErr error
	}{
		{"empty", nil, ErrBundleArity},
		{"two", []blobs.Hash{hash, hash}, ErrBundleArity},
		{"four", []blobs.Hash{hash, hash, hash, hash}, ErrBundleArity},
		{"three", []blobs.Hash{hash, hash, hash}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseBundle(blobs.NewHashSequence(tt.hashes).Bytes())
			if !errors.Is(err, tt.wantErr) {
				t.Errorf("ParseBundle(%d hashes) = %v, want %v", len(tt.hashes), err, tt.wantErr)
			}
		})
	}
	if _, err := ParseBundle([]byte("short")); err == nil {
		t.Error("ParseBundle of a truncated sequence = nil error")
	}
}

// TestPublishFiles checks that a published version is retrievable file by
// file, that the bundle blob is what the index records, and that a version
// the node does not hold is reported as ErrNotFound.
func TestPublishFiles(t *testing.T) {
	ctx := context.Background()
	node := newTestNode(t)
	mv := module.Version{Path: "example.com/a", Version: "v1.0.0"}
	files := Files{Info: []byte(`{"Version":"v1.0.0"}`), Mod: []byte("module example.com/a\n"), Zip: []byte("PK-not-really")}

	hash, err := node.Publish(ctx, mv, files)
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if got, ok := node.Bundle(mv); !ok || got != hash {
		t.Fatalf("Bundle(%v) = %v, %v, want %v", mv, got, ok, hash)
	}
	for _, which := range []File{Info, Mod, Zip} {
		got, err := node.File(ctx, mv, which)
		if err != nil {
			t.Fatalf("File(%v, %s): %v", mv, which, err)
		}
		if string(got) != string(files.File(which)) {
			t.Errorf("File(%v, %s) = %q, want %q", mv, which, got, files.File(which))
		}
	}
	missing := module.Version{Path: "example.com/a", Version: "v2.0.0"}
	if _, err := node.File(ctx, missing, Mod); !errors.Is(err, ErrNotFound) {
		t.Errorf("File(%v) = %v, want ErrNotFound", missing, err)
	}
}

func TestPublishRejects(t *testing.T) {
	ctx := context.Background()
	node := newTestNode(t)
	files := Files{Info: []byte("{}"), Mod: []byte("module example.com/a\n"), Zip: []byte("zip")}
	tests := []struct {
		name  string
		mv    module.Version
		files Files
	}{
		{"non-canonical version", module.Version{Path: "example.com/a", Version: "master"}, files},
		{"bad module path", module.Version{Path: "example.com/a@b", Version: "v1.0.0"}, files},
		{"missing zip", module.Version{Path: "example.com/a", Version: "v1.0.0"}, Files{Info: files.Info, Mod: files.Mod}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := node.Publish(ctx, tt.mv, tt.files); err == nil {
				t.Errorf("Publish(%v) = nil error, want a rejection", tt.mv)
			}
		})
	}
}

// newTestNode returns a node with its own swarm and no peers.
func newTestNode(t *testing.T) *Node {
	t.Helper()
	node, err := NewSwarm()
	if err != nil {
		t.Fatal(err)
	}
	return node
}

// newJoinedNode returns a node sharing ns with an existing swarm, fetching
// blobs it does not hold with get.
func newJoinedNode(t *testing.T, ns docs.NamespaceSecret, get BlobGetter) *Node {
	t.Helper()
	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNode(store, docs.NewMemoryStore(), ns, get)
	if err != nil {
		t.Fatal(err)
	}
	return node
}
