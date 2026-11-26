package torrentiroh

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/tmc/go-iroh/blobs"
)

// newTestStore returns a filesystem blob store in a temporary directory.
func newTestStore(t *testing.T) *blobs.FSStore {
	t.Helper()
	store, err := blobs.NewFSStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFSStore: %v", err)
	}
	return store
}

// newTestClient returns an offline client: it can add, materialize, and
// collect, but has no discovery and no dialer.
func newTestClient(t *testing.T) *Client {
	t.Helper()
	return newTestClientOn(t, newTestStore(t), nil, nil)
}

func newTestClientOn(t *testing.T, store PieceStore, discovery Discovery, dial Dialer) *Client {
	t.Helper()
	c, err := NewClient(store, discovery, dial, testPolicy())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	return c
}

// testPolicy keeps the timeouts short so a failing test fails quickly.
func testPolicy() Policy {
	p := DefaultPolicy()
	p.RequestTimeout = 10 * 1e9 // 10s
	return p
}

// writeTree writes files into a fresh directory and returns its path. Keys are
// slash-separated relative paths.
func writeTree(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		full := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// storeManifest writes m and every piece of content into c's store, as if the
// torrent had been downloaded, and returns its id.
func storeManifest(t *testing.T, c *Client, m Manifest, content map[string][]byte) blobs.Hash {
	t.Helper()
	ctx := context.Background()
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.writeBlob(ctx, data)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.SetTag(tagName(id, tagManifest, ""), blobs.RawHash(id)); err != nil {
		t.Fatal(err)
	}
	for _, ref := range m.Pieces() {
		body := content[m.Files[ref.File].Path]
		end := min(int(ref.Offset+ref.Length), len(body))
		if _, err := c.writeBlob(ctx, body[ref.Offset:end]); err != nil {
			t.Fatal(err)
		}
	}
	if err := c.tagContent(ctx, id, m); err != nil {
		t.Fatal(err)
	}
	if _, err := c.register(ctx, m); err != nil {
		t.Fatal(err)
	}
	return id
}
