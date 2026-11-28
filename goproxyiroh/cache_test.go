package goproxyiroh

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"golang.org/x/mod/module"
)

func TestCacheLRUEviction(t *testing.T) {
	ctx := context.Background()
	fs, err := blobs.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.Close() })

	// Budget holds two 100-byte blobs, not three.
	cache, err := NewCache(fs, 250)
	if err != nil {
		t.Fatal(err)
	}

	b1 := bytes.Repeat([]byte("a"), 100)
	b2 := bytes.Repeat([]byte("b"), 100)
	b3 := bytes.Repeat([]byte("c"), 100)

	h1, err := blobs.WriteBlob(ctx, cache, b1)
	if err != nil {
		t.Fatalf("write b1: %v", err)
	}
	h2, err := blobs.WriteBlob(ctx, cache, b2)
	if err != nil {
		t.Fatalf("write b2: %v", err)
	}
	if got := cache.Bytes(); got != 200 {
		t.Fatalf("cache.Bytes() = %d, want 200", got)
	}

	// Touch b1 so b2 becomes the least-recently-used blob.
	if got, err := blobs.ReadBlob(ctx, cache, h1); err != nil || !bytes.Equal(got, b1) {
		t.Fatalf("read b1: %v", err)
	}

	// Writing b3 (total 300 > 250) must evict b2 and run FSStore.GC.
	h3, err := blobs.WriteBlob(ctx, cache, b3)
	if err != nil {
		t.Fatalf("write b3: %v", err)
	}
	if got := cache.Bytes(); got > 250 {
		t.Fatalf("cache.Bytes() = %d, exceeds budget 250", got)
	}
	if got := cache.Len(); got != 2 {
		t.Fatalf("cache.Len() = %d, want 2", got)
	}

	// b2 must be gone from the underlying FSStore; b1 and b3 must remain.
	if _, err := blobs.ReadBlob(ctx, fs, h2); !errors.Is(err, blobs.ErrBlobNotFound) {
		t.Errorf("evicted b2 still readable: err = %v, want ErrBlobNotFound", err)
	}
	for name, h := range map[string]blobs.Hash{"b1": h1, "b3": h3} {
		if _, err := blobs.ReadBlob(ctx, fs, h); err != nil {
			t.Errorf("retained %s unreadable: %v", name, err)
		}
	}
}

func TestCacheRestartEnforcesBudget(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	fs1, err := blobs.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	c1, err := NewCache(fs1, 0) // unbounded initially
	if err != nil {
		t.Fatal(err)
	}
	for i := range 4 {
		data := bytes.Repeat([]byte{byte('0' + i)}, 100)
		if _, err := blobs.WriteBlob(ctx, c1, data); err != nil {
			t.Fatal(err)
		}
	}
	if got := c1.Bytes(); got != 400 {
		t.Fatalf("initial cache.Bytes() = %d, want 400", got)
	}
	if err := c1.Close(); err != nil {
		t.Fatal(err)
	}

	// Reopen with a tighter 200-byte budget; NewCache must evict excess on startup.
	fs2, err := blobs.NewFSStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs2.Close() })
	c2, err := NewCache(fs2, 200)
	if err != nil {
		t.Fatal(err)
	}
	if got := c2.Bytes(); got > 200 {
		t.Fatalf("reopened cache.Bytes() = %d, exceeds budget 200", got)
	}
	if got := c2.Len(); got != 2 {
		t.Fatalf("reopened cache.Len() = %d, want 2", got)
	}
}

func TestCacheWithNodePublish(t *testing.T) {
	ctx := context.Background()
	fs, err := blobs.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = fs.Close() })

	// Budget comfortably fits one module version (~2 KiB) but not two.
	cache, err := NewCache(fs, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ns, err := docs.GenerateNamespaceSecret()
	if err != nil {
		t.Fatal(err)
	}
	node, err := NewNode(cache, docs.NewMemoryStore(), ns, nil)
	if err != nil {
		t.Fatal(err)
	}

	mkFiles := func(ver string, zipSize int) Files {
		return Files{
			Info: []byte(`{"Version":"` + ver + `"}`),
			Mod:  []byte("module example.com/m\n\ngo 1.26\n"),
			Zip:  bytes.Repeat([]byte(ver), zipSize/len(ver)),
		}
	}
	v1 := module.Version{Path: "example.com/m", Version: "v1.0.0"}
	v2 := module.Version{Path: "example.com/m", Version: "v2.0.0"}
	if _, err := node.Publish(ctx, v1, mkFiles("v1.0.0", 1200)); err != nil {
		t.Fatalf("publish v1: %v", err)
	}
	if _, err := node.Publish(ctx, v2, mkFiles("v2.0.0", 1200)); err != nil {
		t.Fatalf("publish v2: %v", err)
	}
	if got := cache.Bytes(); got > 2048 {
		t.Fatalf("cache.Bytes() = %d, exceeds budget 2048", got)
	}
	// v2's zip (most recently written) must still be served.
	if _, err := node.File(ctx, v2, Zip); err != nil {
		t.Fatalf("node.File(v2, Zip): %v", err)
	}
}
