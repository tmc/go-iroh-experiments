package torrentiroh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"

	"github.com/tmc/go-iroh/blobs"
)

// materialize assembles the verified pieces of m into dst.
//
// Everything is written into a fresh staging directory next to dst through an
// [os.Root], so no manifest path can escape it however it is spelled, and the
// staging tree is renamed into place only after every file hash and the
// collection root verify. A failure at any point leaves dst absent.
func (c *Client) materialize(ctx context.Context, id blobs.Hash, m Manifest, dst string) error {
	if dst == "" {
		return errors.New("torrentiroh: empty destination")
	}
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("torrentiroh: destination %q already exists", dst)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	parent := filepath.Dir(dst)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	staging, err := os.MkdirTemp(parent, ".torrentiroh-")
	if err != nil {
		return err
	}
	committed := false
	defer func() {
		if !committed {
			os.RemoveAll(staging)
		}
	}()
	root, err := os.OpenRoot(staging)
	if err != nil {
		return err
	}
	defer root.Close()

	refs := m.Pieces()
	next := 0
	for _, f := range m.Files {
		if err := c.writeFile(ctx, root, f, refs[next:next+len(f.Pieces)]); err != nil {
			return err
		}
		next += len(f.Pieces)
		if err := c.verifyFile(ctx, id, root, m, f); err != nil {
			return err
		}
	}
	// The collection root is recomputed from the file hashes that were just
	// verified against the bytes on disk, so it is a check on the assembled
	// tree and not only on the manifest.
	if err := c.storeCollection(ctx, m); err != nil {
		return err
	}
	if err := os.Rename(staging, dst); err != nil {
		return err
	}
	committed = true
	return nil
}

// writeFile creates one file in the staging root and writes its pieces in
// order. Parent directories are created as needed; the file itself is created
// with O_EXCL, so a manifest whose paths collide on the target filesystem
// fails here instead of silently overwriting.
func (c *Client) writeFile(ctx context.Context, root *os.Root, f File, refs []PieceRef) error {
	if dir := path.Dir(f.Path); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	w, err := root.OpenFile(f.Path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, os.FileMode(f.Mode))
	if err != nil {
		return err
	}
	defer w.Close()
	var written uint64
	for _, ref := range refs {
		data, err := blobs.ReadBlob(ctx, c.store, ref.Hash)
		if err != nil {
			return fmt.Errorf("torrentiroh: read piece %v: %w", ref.Hash.Short(), err)
		}
		if uint64(len(data)) != ref.Length {
			return fmt.Errorf("torrentiroh: piece %v is %d bytes, manifest says %d", ref.Hash.Short(), len(data), ref.Length)
		}
		if _, err := w.Write(data); err != nil {
			return err
		}
		written += ref.Length
	}
	if written != f.Size {
		return fmt.Errorf("torrentiroh: %q assembled to %d bytes, manifest says %d", f.Path, written, f.Size)
	}
	// The mode is set explicitly rather than left to the process umask, and
	// it is the only filesystem metadata this package reproduces.
	if err := w.Chmod(os.FileMode(f.Mode)); err != nil {
		return err
	}
	return w.Close()
}

// verifyFile hashes the assembled file and imports it as its own blob, so a
// completed download can serve the whole file as well as its pieces.
func (c *Client) verifyFile(ctx context.Context, id blobs.Hash, root *os.Root, m Manifest, f File) error {
	r, err := root.Open(f.Path)
	if err != nil {
		return err
	}
	defer r.Close()
	hash, err := blobs.ReadFromBlob(ctx, storeSink{c.store}, io.Reader(r))
	if err != nil {
		return err
	}
	if hash != f.Hash {
		return fmt.Errorf("torrentiroh: %q assembled to %v, manifest says %v", f.Path, hash.Short(), f.Hash.Short())
	}
	index := -1
	for i := range m.Files {
		if m.Files[i].Path == f.Path {
			index = i
			break
		}
	}
	if index < 0 {
		return fmt.Errorf("torrentiroh: %q is not in the manifest", f.Path)
	}
	return c.store.SetTag(tagName(id, tagFile, fmt.Sprintf("%08x", index)), blobs.RawHash(hash))
}

// storeSink adapts a PieceStore to the blobs.Sink the import helpers want.
type storeSink struct{ store PieceStore }

func (s storeSink) NewBlob(ctx context.Context) (blobs.BlobWriter, error) {
	return s.store.NewBlob(ctx)
}
