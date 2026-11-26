package goproxyiroh

import (
	"fmt"
	"strings"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"golang.org/x/mod/module"
)

// indexPut records bundle as the bundle hash of mv, written with the given
// author in the namespace ns.
func indexPut(doc *docs.MemoryStore, ns docs.NamespaceSecret, author docs.Author, mv module.Version, bundle blobs.Hash) error {
	key, err := indexKey(mv)
	if err != nil {
		return fmt.Errorf("goproxyiroh: index %s: %w", mv, err)
	}
	id := docs.NewRecordIdentifier(ns.ID(), author.ID(), []byte(key))
	record := docs.NewRecord(bundle, bundleLen, uint64(time.Now().UnixMicro()))
	doc.Put(docs.NewSignedEntry(docs.NewEntry(id, record), ns, author))
	return nil
}

// indexLookup returns the bundle hash recorded for mv by any author.
//
// Two authors publishing the same version is expected: the mapping is
// verified by the go command against go.sum either way. When authors
// disagree, the earliest entry wins, since a later entry can only be a
// republication of a version that was already immutable.
func indexLookup(doc *docs.MemoryStore, ns docs.NamespaceID, mv module.Version) (blobs.Hash, bool) {
	key, err := indexKey(mv)
	if err != nil {
		return blobs.Hash{}, false
	}
	var best docs.SignedEntry
	var found bool
	for _, entry := range doc.Entries() {
		if entry.Entry.Namespace() != ns || string(entry.Entry.Key()) != key {
			continue
		}
		if !found || entry.Entry.Timestamp() < best.Entry.Timestamp() {
			best, found = entry, true
		}
	}
	if !found {
		return blobs.Hash{}, false
	}
	return best.Entry.Record.Hash, true
}

// indexVersions returns every version of the module path recorded in the
// index, in no particular order and without duplicates.
func indexVersions(doc *docs.MemoryStore, ns docs.NamespaceID, path string) []string {
	prefix, err := versionPrefix(path)
	if err != nil {
		return nil
	}
	seen := make(map[string]bool)
	var versions []string
	for _, entry := range doc.Entries() {
		if entry.Entry.Namespace() != ns {
			continue
		}
		key := string(entry.Entry.Key())
		if !strings.HasPrefix(key, prefix) {
			continue
		}
		version, ok := keyVersion(prefix, key)
		if !ok || seen[version] {
			continue
		}
		seen[version] = true
		versions = append(versions, version)
	}
	return versions
}
