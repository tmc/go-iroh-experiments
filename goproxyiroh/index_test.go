package goproxyiroh

import (
	"slices"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"golang.org/x/mod/module"
)

func TestIndexVersions(t *testing.T) {
	doc := docs.NewMemoryStore()
	ns, author := testNamespace(t)
	versions := []string{"v1.0.0", "v1.1.0", "v1.1.0-pre", "v0.0.0-20200101000000-abcdefabcdef"}
	for _, v := range versions {
		mv := module.Version{Path: "example.com/a", Version: v}
		if err := indexPut(doc, ns, author, mv, blobs.NewHash([]byte(v))); err != nil {
			t.Fatal(err)
		}
	}
	// A version of another module must not show up under this one, and
	// neither must a version of a module whose path extends it.
	other := module.Version{Path: "example.com/a/b", Version: "v9.0.0"}
	if err := indexPut(doc, ns, author, other, blobs.NewHash([]byte("other"))); err != nil {
		t.Fatal(err)
	}

	got := indexVersions(doc, ns.ID(), "example.com/a")
	slices.Sort(got)
	want := slices.Clone(versions)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("indexVersions = %q, want %q", got, want)
	}
	if got := indexVersions(doc, ns.ID(), "example.com/a/b"); !slices.Equal(got, []string{"v9.0.0"}) {
		t.Errorf("indexVersions of the nested module = %q", got)
	}
	if got := indexVersions(doc, ns.ID(), "example.com/unknown"); got != nil {
		t.Errorf("indexVersions of an unknown module = %q, want nil", got)
	}
}

// TestIndexShadowing pins the reason index keys end in a terminal segment:
// iroh-docs deletes older entries whose keys extend a newly inserted key,
// so a key that is a prefix of another erases it.
func TestIndexShadowing(t *testing.T) {
	doc := docs.NewMemoryStore()
	ns, author := testNamespace(t)
	for _, v := range []string{"v1.0.0", "v1.0.0-pre"} {
		mv := module.Version{Path: "example.com/a", Version: v}
		if err := indexPut(doc, ns, author, mv, blobs.NewHash([]byte(v))); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"v1.0.0", "v1.0.0-pre"} {
		mv := module.Version{Path: "example.com/a", Version: v}
		if _, ok := indexLookup(doc, ns.ID(), mv); !ok {
			t.Errorf("%v was shadowed by a sibling key", mv)
		}
	}
}

// TestIndexDisagreement checks the rule for two authors publishing
// different bundles for one version: the earliest entry wins, since a
// version is immutable once published.
func TestIndexDisagreement(t *testing.T) {
	doc := docs.NewMemoryStore()
	ns, first := testNamespace(t)
	second, err := docs.GenerateAuthor()
	if err != nil {
		t.Fatal(err)
	}
	mv := module.Version{Path: "example.com/a", Version: "v1.0.0"}
	key, err := indexKey(mv)
	if err != nil {
		t.Fatal(err)
	}
	early := blobs.NewHash([]byte("early"))
	late := blobs.NewHash([]byte("late"))
	put := func(author docs.Author, hash blobs.Hash, timestamp uint64) {
		id := docs.NewRecordIdentifier(ns.ID(), author.ID(), []byte(key))
		record := docs.NewRecord(hash, bundleLen, timestamp)
		doc.Put(docs.NewSignedEntry(docs.NewEntry(id, record), ns, author))
	}
	put(second, late, 2000)
	put(first, early, 1000)

	if got, ok := indexLookup(doc, ns.ID(), mv); !ok || got != early {
		t.Errorf("indexLookup = %v, %v, want the earliest entry %v", got, ok, early)
	}
}

func testNamespace(t *testing.T) (docs.NamespaceSecret, docs.Author) {
	t.Helper()
	ns, err := docs.GenerateNamespaceSecret()
	if err != nil {
		t.Fatal(err)
	}
	author, err := docs.GenerateAuthor()
	if err != nil {
		t.Fatal(err)
	}
	return ns, author
}
