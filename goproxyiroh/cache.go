package goproxyiroh

import (
	"container/list"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/tmc/go-iroh/blobs"
)

const lruTagPrefix = "lru:"

// Cache wraps a [blobs.FSStore] with a bounded least-recently-used byte
// budget. Every blob committed through Cache is tagged so [blobs.FSStore.GC]
// retains it; when total cached bytes exceed MaxBytes, the least-recently-used
// blobs are untagged and reclaimed by [blobs.FSStore.GC].
//
// A Cache is safe for concurrent use.
type Cache struct {
	store    *blobs.FSStore
	maxBytes int64

	mu         sync.Mutex
	order      *list.List // front = most recently used, back = least recently used
	entries    map[blobs.Hash]*list.Element
	totalBytes int64
}

type cacheEntry struct {
	hash blobs.Hash
	size int64
}

var (
	_ blobs.Store  = (*Cache)(nil)
	_ blobs.Sink   = (*Cache)(nil)
	_ blobs.Stater = (*Cache)(nil)
)

// NewCache wraps store with an LRU byte budget of maxBytes. A non-positive
// maxBytes disables eviction while still tagging committed blobs.
//
// Any blobs already tagged by a previous Cache on the same store are loaded
// into the LRU; if they already exceed maxBytes, excess entries are evicted
// and garbage-collected immediately.
func NewCache(store *blobs.FSStore, maxBytes int64) (*Cache, error) {
	if store == nil {
		return nil, errors.New("goproxyiroh: nil fs store")
	}
	c := &Cache{
		store:    store,
		maxBytes: maxBytes,
		order:    list.New(),
		entries:  make(map[blobs.Hash]*list.Element),
	}
	tags, err := store.Tags()
	if err != nil {
		return nil, fmt.Errorf("goproxyiroh: list cache tags: %w", err)
	}
	ctx := context.Background()
	for _, tag := range tags {
		if !strings.HasPrefix(tag.Name, lruTagPrefix) {
			continue
		}
		h := tag.Value.Hash
		status, err := store.BlobStatus(ctx, h)
		if err != nil || !status.IsComplete() {
			_, _ = store.DeleteTag(tag.Name)
			continue
		}
		if _, exists := c.entries[h]; exists {
			continue
		}
		elem := c.order.PushBack(&cacheEntry{hash: h, size: status.Size})
		c.entries[h] = elem
		c.totalBytes += status.Size
	}
	if evicted, err := c.evictLocked(); err != nil {
		return nil, err
	} else if evicted > 0 {
		if _, err := c.store.GC(ctx); err != nil {
			return nil, fmt.Errorf("goproxyiroh: initial cache gc: %w", err)
		}
	}
	return c, nil
}

// Open opens hash from the underlying store and marks it most recently used.
func (c *Cache) Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error) {
	blob, err := c.store.Open(ctx, hash)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	if elem, ok := c.entries[hash]; ok {
		c.order.MoveToFront(elem)
	}
	c.mu.Unlock()
	return blob, nil
}

// BlobStatus reports the status of hash without changing its LRU position.
func (c *Cache) BlobStatus(ctx context.Context, hash blobs.Hash) (blobs.BlobStatus, error) {
	return c.store.BlobStatus(ctx, hash)
}

// NewBlob returns a [blobs.BlobWriter] that records the committed blob in the
// LRU cache and triggers eviction and GC if the byte budget is exceeded.
func (c *Cache) NewBlob(ctx context.Context) (blobs.BlobWriter, error) {
	w, err := c.store.NewBlob(ctx)
	if err != nil {
		return nil, err
	}
	return &cacheBlobWriter{cache: c, w: w, ctx: ctx}, nil
}

// Bytes returns the total size in bytes of blobs currently tracked by the cache.
func (c *Cache) Bytes() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.totalBytes
}

// Len returns the number of blobs currently tracked by the cache.
func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// MaxBytes returns the configured byte budget (<= 0 means unbounded).
func (c *Cache) MaxBytes() int64 { return c.maxBytes }

// GC runs garbage collection on the underlying [blobs.FSStore].
func (c *Cache) GC(ctx context.Context) (blobs.GCResult, error) {
	return c.store.GC(ctx)
}

// Close closes the underlying [blobs.FSStore].
func (c *Cache) Close() error {
	return c.store.Close()
}

func (c *Cache) record(ctx context.Context, hash blobs.Hash, size int64) error {
	c.mu.Lock()
	if elem, ok := c.entries[hash]; ok {
		c.order.MoveToFront(elem)
		c.mu.Unlock()
		return nil
	}
	if err := c.store.SetTag(lruTag(hash), blobs.RawHash(hash)); err != nil {
		c.mu.Unlock()
		return fmt.Errorf("goproxyiroh: tag cached blob: %w", err)
	}
	elem := c.order.PushFront(&cacheEntry{hash: hash, size: size})
	c.entries[hash] = elem
	c.totalBytes += size
	evicted, err := c.evictLocked()
	c.mu.Unlock()
	if err != nil {
		return err
	}
	if evicted > 0 {
		if _, err := c.store.GC(ctx); err != nil {
			return fmt.Errorf("goproxyiroh: cache gc: %w", err)
		}
	}
	return nil
}

// evictLocked untags the least-recently-used entries until totalBytes is
// within maxBytes (always keeping at least the most recently written blob).
// Caller must hold c.mu.
func (c *Cache) evictLocked() (int, error) {
	if c.maxBytes <= 0 {
		return 0, nil
	}
	var evicted int
	for c.totalBytes > c.maxBytes && c.order.Len() > 1 {
		back := c.order.Back()
		entry := back.Value.(*cacheEntry)
		if _, err := c.store.DeleteTag(lruTag(entry.hash)); err != nil {
			return evicted, fmt.Errorf("goproxyiroh: untag evicted blob: %w", err)
		}
		c.order.Remove(back)
		delete(c.entries, entry.hash)
		c.totalBytes -= entry.size
		evicted++
	}
	return evicted, nil
}

func lruTag(h blobs.Hash) string { return lruTagPrefix + h.String() }

type cacheBlobWriter struct {
	cache *Cache
	w     blobs.BlobWriter
	ctx   context.Context
	size  int64
}

func (w *cacheBlobWriter) Write(p []byte) (int, error) {
	n, err := w.w.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *cacheBlobWriter) Commit() (*blobs.TempTag, error) {
	tag, err := w.w.Commit()
	if err != nil {
		return nil, err
	}
	if err := w.cache.record(w.ctx, tag.Hash(), w.size); err != nil {
		_ = tag.Close()
		return nil, err
	}
	return tag, nil
}

func (w *cacheBlobWriter) Close() error {
	return w.w.Close()
}
