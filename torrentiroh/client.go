package torrentiroh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/netaddr"
)

// A PieceStore is the part of an iroh blob store this package needs: read a
// blob, add a blob, ask whether a blob is complete, and name blobs with tags
// so they survive garbage collection. [blobs.FSStore] satisfies it.
type PieceStore interface {
	Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error)
	NewBlob(ctx context.Context) (blobs.BlobWriter, error)
	BlobStatus(ctx context.Context, hash blobs.Hash) (blobs.BlobStatus, error)
	SetTag(name string, value blobs.HashAndFormat) error
	DeleteTag(name string) (bool, error)
	Tags() ([]blobs.TagInfo, error)
}

// ErrIncomplete reports that a torrent could not be completed from the
// providers that were reachable. It never means the content does not exist.
var ErrIncomplete = errors.New("torrentiroh: torrent incomplete")

// A Client downloads, verifies, seeds, and retains torrents against one local
// blob store.
//
// The zero Client is not usable; construct one with [NewClient]. A Client is
// safe for concurrent use.
type Client struct {
	store     PieceStore
	discovery Discovery
	dial      Dialer
	policy    Policy

	// makeFetcher overrides how network operations are performed. It is nil
	// in production, where a fetcher over the client's Dialer is used.
	makeFetcher func() fetcher

	mu       sync.Mutex
	torrents map[blobs.Hash]*torrent
}

// A torrent is the local state of one known manifest: which pieces are held
// and how many times that has changed.
type torrent struct {
	manifest   Manifest
	bits       Bitfield
	generation uint64
	served     time.Time // last answered availability query
}

// NewClient returns a client over store. It adopts every torrent the store
// already holds, so a restarted process resumes and seeds what it has without
// being told.
//
// discovery and dial may be nil for a purely local client: Add, Status, and
// garbage collection work offline, while Get and Seed report an error.
func NewClient(store PieceStore, discovery Discovery, dial Dialer, policy Policy) (*Client, error) {
	if store == nil {
		return nil, errors.New("torrentiroh: nil piece store")
	}
	c := &Client{
		store:     store,
		discovery: discovery,
		dial:      dial,
		policy:    policy.withDefaults(),
		torrents:  make(map[blobs.Hash]*torrent),
	}
	if err := c.adopt(context.Background()); err != nil {
		return nil, err
	}
	return c, nil
}

// adopt loads every manifest the store has tagged and recomputes its
// availability from the blobs actually present. Tags are a cache of what was
// downloaded; the blob store is the truth.
func (c *Client) adopt(ctx context.Context) error {
	tags, err := c.store.Tags()
	if err != nil {
		return fmt.Errorf("torrentiroh: list tags: %w", err)
	}
	for _, tag := range tags {
		id, kind, _, ok := parseTagName(tag.Name)
		if !ok || kind != tagManifest {
			continue
		}
		data, err := blobs.ReadBlob(ctx, c.store, id)
		if err != nil {
			// The manifest blob is gone: the tag is stale and the torrent
			// is simply not known until it is fetched again.
			continue
		}
		m, err := ParseManifest(data)
		if err != nil {
			continue
		}
		if got := blobs.NewHash(data); got != id {
			continue
		}
		if _, err := c.register(ctx, m); err != nil {
			return err
		}
	}
	return nil
}

// register adds m to the client's known torrents, recomputing its bitfield
// from the store, and returns the resulting state.
func (c *Client) register(ctx context.Context, m Manifest) (*torrent, error) {
	id, err := m.ID()
	if err != nil {
		return nil, err
	}
	bits, err := c.localBits(ctx, m)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.torrents[id]; ok {
		t.bits = bits
		return t, nil
	}
	t := &torrent{manifest: m, bits: bits}
	c.torrents[id] = t
	return t, nil
}

// localBits reports which pieces of m are present and complete in the store.
func (c *Client) localBits(ctx context.Context, m Manifest) (Bitfield, error) {
	refs := m.Pieces()
	bits := NewBitfield(len(refs))
	for i, ref := range refs {
		st, err := c.store.BlobStatus(ctx, ref.Hash)
		if err != nil {
			return nil, fmt.Errorf("torrentiroh: blob status: %w", err)
		}
		if st.IsComplete() {
			bits.Set(i)
		}
	}
	return bits, nil
}

// Have implements [Availability] from the client's own state, so an endpoint
// serving [Handler] answers only for torrents it actually knows.
func (c *Client) Have(_ context.Context, manifest blobs.Hash) (Bitfield, int, uint64, bool, error) {
	c.mu.Lock()
	t, ok := c.torrents[manifest]
	if !ok {
		c.mu.Unlock()
		return nil, 0, 0, false, nil
	}
	bits, pieces, generation := slices.Clone(t.bits), t.manifest.PieceCount(), t.generation
	now := time.Now()
	stale := now.Sub(t.served) >= time.Minute
	if stale {
		t.served = now
	}
	c.mu.Unlock()
	// Recording service is what orders quota reclamation, and it is written
	// at most once a minute so a busy seed does not rewrite a tag per query.
	if stale {
		if err := c.markServed(manifest, now); err != nil {
			return nil, 0, 0, false, err
		}
	}
	return bits, pieces, generation, true, nil
}

// Torrents returns the ids of every torrent this store knows, in hash order.
func (c *Client) Torrents() []blobs.Hash {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]blobs.Hash, 0, len(c.torrents))
	for id := range c.torrents {
		out = append(out, id)
	}
	slices.SortFunc(out, func(a, b blobs.Hash) int { return strings.Compare(a.String(), b.String()) })
	return out
}

// Manifest returns a known torrent's manifest.
func (c *Client) Manifest(manifest blobs.Hash) (Manifest, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	t, ok := c.torrents[manifest]
	if !ok {
		return Manifest{}, false
	}
	return t.manifest, true
}

// AddOptions controls how a file tree becomes a torrent.
type AddOptions struct {
	// Name is a display name recorded in the magnet. It is untrusted
	// presentation text and is not part of content identity.
	Name string

	// PieceSize is the piece length, a power of two in [MinPieceSize,
	// MaxPieceSize]. Zero means DefaultPieceSize.
	PieceSize uint32

	// Trackers are announced to and recorded in the magnet as hints.
	Trackers []netaddr.EndpointAddr

	// Discovery, when false, skips the completion announcement. Add always
	// works offline.
	Announce bool
}

// Add imports a file tree, writes its manifest, and returns the magnet naming
// it. Each argument contributes its base name to the manifest paths, so
// adding a directory reproduces that directory.
//
// Only regular files are imported. A symbolic link, device, socket, or FIFO is
// an error rather than something silently dropped or followed, because a
// torrent that quietly omits part of a tree is worse than one that refuses to
// exist.
func (c *Client) Add(ctx context.Context, paths []string, opts AddOptions) (Magnet, error) {
	pieceSize := opts.PieceSize
	if pieceSize == 0 {
		pieceSize = DefaultPieceSize
	}
	if pieceSize < MinPieceSize || pieceSize > MaxPieceSize || pieceSize&(pieceSize-1) != 0 {
		return Magnet{}, fmt.Errorf("torrentiroh: piece size %d is not a power of two in [%d, %d]", pieceSize, MinPieceSize, MaxPieceSize)
	}
	if len(paths) == 0 {
		return Magnet{}, errors.New("torrentiroh: no paths to add")
	}
	sources, err := collectSources(paths)
	if err != nil {
		return Magnet{}, err
	}
	files := make([]File, 0, len(sources))
	for _, src := range sources {
		f, err := c.importFile(ctx, src.local, src.name, pieceSize)
		if err != nil {
			return Magnet{}, err
		}
		files = append(files, f)
	}
	m, err := NewManifest(pieceSize, files)
	if err != nil {
		return Magnet{}, err
	}
	data, err := m.MarshalBinary()
	if err != nil {
		return Magnet{}, err
	}
	id, err := c.writeBlob(ctx, data)
	if err != nil {
		return Magnet{}, err
	}
	// Tag every piece, every complete file, the collection, and the manifest
	// itself, then pin the torrent, so nothing added is collectible.
	if err := c.storeCollection(ctx, m); err != nil {
		return Magnet{}, err
	}
	if err := c.store.SetTag(tagName(id, tagManifest, ""), blobs.RawHash(id)); err != nil {
		return Magnet{}, err
	}
	if err := c.tagContent(ctx, id, m); err != nil {
		return Magnet{}, err
	}
	if err := c.Pin(id, PinSeed, time.Time{}); err != nil {
		return Magnet{}, err
	}
	if _, err := c.register(ctx, m); err != nil {
		return Magnet{}, err
	}
	if opts.Announce && c.discovery != nil {
		if err := c.discovery.Announce(ctx, id, true); err != nil {
			return Magnet{}, err
		}
	}
	return Magnet{Manifest: id, Trackers: slices.Clone(opts.Trackers), DisplayName: opts.Name}, nil
}

// a source is one local file and the manifest path it will occupy.
type source struct {
	local string
	name  string
}

// collectSources expands the command-line arguments into manifest entries,
// rejecting anything that is not a regular file and any path that would
// collide with another.
func collectSources(paths []string) ([]source, error) {
	var out []source
	seen := make(map[string]string)
	add := func(local, name string) error {
		if err := validPath(name); err != nil {
			return err
		}
		if prev, ok := seen[name]; ok {
			return fmt.Errorf("torrentiroh: %q and %q both map to %q", prev, local, name)
		}
		seen[name] = local
		out = append(out, source{local: local, name: name})
		return nil
	}
	for _, p := range paths {
		clean := filepath.Clean(p)
		info, err := os.Lstat(clean)
		if err != nil {
			return nil, err
		}
		base := filepath.Base(clean)
		switch {
		case info.Mode().IsRegular():
			if err := add(clean, base); err != nil {
				return nil, err
			}
		case info.IsDir():
			err := filepath.WalkDir(clean, func(name string, d fs.DirEntry, err error) error {
				if err != nil {
					return err
				}
				if d.IsDir() {
					return nil
				}
				info, err := d.Info()
				if err != nil {
					return err
				}
				if !info.Mode().IsRegular() {
					return fmt.Errorf("torrentiroh: %q is not a regular file", name)
				}
				rel, err := filepath.Rel(clean, name)
				if err != nil {
					return err
				}
				return add(name, path.Join(base, filepath.ToSlash(rel)))
			})
			if err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("torrentiroh: %q is not a regular file", clean)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("torrentiroh: no regular files to add")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, nil
}

// importFile stores one file as its pieces and as a complete blob in a single
// pass, and returns its manifest entry.
func (c *Client) importFile(ctx context.Context, local, name string, pieceSize uint32) (File, error) {
	f, err := os.Open(local)
	if err != nil {
		return File{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return File{}, err
	}
	if !info.Mode().IsRegular() {
		return File{}, fmt.Errorf("torrentiroh: %q is not a regular file", local)
	}
	mode := uint16(ModeRegular)
	if info.Mode().Perm()&0o111 != 0 {
		mode = ModeExecutable
	}
	whole, err := c.store.NewBlob(ctx)
	if err != nil {
		return File{}, err
	}
	defer whole.Close()

	out := File{Path: name, Mode: mode, Size: uint64(info.Size())}
	buf := make([]byte, pieceSize)
	var read uint64
	for {
		n, err := io.ReadFull(f, buf)
		if n > 0 {
			read += uint64(n)
			if _, err := whole.Write(buf[:n]); err != nil {
				return File{}, err
			}
			h, err := c.writeBlob(ctx, buf[:n])
			if err != nil {
				return File{}, err
			}
			out.Pieces = append(out.Pieces, h)
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			break
		}
		if err != nil {
			return File{}, err
		}
	}
	if read != out.Size {
		return File{}, fmt.Errorf("torrentiroh: %q changed while being added", local)
	}
	tag, err := whole.Commit()
	if err != nil {
		return File{}, err
	}
	defer tag.Close()
	out.Hash = tag.Hash()
	return out, nil
}

// writeBlob stores data and returns its hash, holding the temporary tag only
// as long as the write.
func (c *Client) writeBlob(ctx context.Context, data []byte) (blobs.Hash, error) {
	w, err := c.store.NewBlob(ctx)
	if err != nil {
		return blobs.Hash{}, err
	}
	defer w.Close()
	if _, err := w.Write(data); err != nil {
		return blobs.Hash{}, err
	}
	tag, err := w.Commit()
	if err != nil {
		return blobs.Hash{}, err
	}
	defer tag.Close()
	return tag.Hash(), nil
}

// storeCollection writes the collection metadata and hash-sequence blobs so an
// ordinary iroh collection client can fetch this tree from a complete peer.
func (c *Client) storeCollection(ctx context.Context, m Manifest) error {
	col := m.Collection()
	if _, err := c.writeBlob(ctx, col.MetadataBytes()); err != nil {
		return err
	}
	root, err := c.writeBlob(ctx, col.HashSequence().Bytes())
	if err != nil {
		return err
	}
	if root != m.CollectionRoot {
		return fmt.Errorf("%w: stored collection root %v, manifest says %v", ErrManifest, root, m.CollectionRoot)
	}
	return nil
}
