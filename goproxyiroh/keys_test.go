package goproxyiroh

import (
	"slices"
	"strings"
	"testing"

	"golang.org/x/mod/module"
)

func TestIndexKey(t *testing.T) {
	tests := []struct {
		name string
		mv   module.Version
		want string
	}{
		{"simple", module.Version{Path: "example.com/a", Version: "v1.0.0"}, "m/example.com/a/@v/v1.0.0/b"},
		{"nested", module.Version{Path: "example.com/a/b", Version: "v1.0.0"}, "m/example.com/a/b/@v/v1.0.0/b"},
		{"escaped path", module.Version{Path: "example.com/A", Version: "v1.0.0"}, "m/example.com/!a/@v/v1.0.0/b"},
		{"escaped version", module.Version{Path: "example.com/a", Version: "v1.0.0-RC1"}, "m/example.com/a/@v/v1.0.0-!r!c1/b"},
		{"incompatible", module.Version{Path: "example.com/a", Version: "v2.0.0+incompatible"}, "m/example.com/a/@v/v2.0.0+incompatible/b"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key, err := indexKey(tt.mv)
			if err != nil {
				t.Fatalf("indexKey(%v) = %v", tt.mv, err)
			}
			if key != tt.want {
				t.Errorf("indexKey(%v) = %q, want %q", tt.mv, key, tt.want)
			}
			prefix, err := versionPrefix(tt.mv.Path)
			if err != nil {
				t.Fatalf("versionPrefix(%q) = %v", tt.mv.Path, err)
			}
			version, ok := keyVersion(prefix, key)
			if !ok || version != tt.mv.Version {
				t.Errorf("keyVersion(%q, %q) = %q, %v, want %q", prefix, key, version, ok, tt.mv.Version)
			}
		})
	}
}

func TestIndexKeyInvalid(t *testing.T) {
	// The key layout relies on module paths not containing '@', which is
	// what makes the "/@v/" infix split every key at the same place.
	for _, path := range []string{"example.com/a/@v", "example.com/a@b", "", "example.com/a/@v/v1.0.0/b"} {
		if _, err := versionPrefix(path); err == nil {
			t.Errorf("versionPrefix(%q) = nil error, want a rejection", path)
		}
	}
	if _, err := indexKey(module.Version{Path: "example.com/a", Version: "v1.0.0/b"}); err == nil {
		t.Error("indexKey with a slash in the version = nil error, want a rejection")
	}
}

// TestKeysPrefixFree checks the invariant that iroh-docs demands: no index
// key may be a prefix of another, or inserting one would delete the other.
func TestKeysPrefixFree(t *testing.T) {
	paths := []string{"example.com/a", "example.com/a/b", "example.com/a/b/c", "example.com/ab", "example.com/A"}
	versions := []string{"v1.0.0", "v1.0.0-pre", "v1.0.0-pre.1", "v1.0.0+incompatible", "v1.0.10", "v0.0.0-20200101000000-abcdefabcdef"}
	var keys []string
	for _, path := range paths {
		for _, version := range versions {
			key, err := indexKey(module.Version{Path: path, Version: version})
			if err != nil {
				t.Fatalf("indexKey(%s@%s) = %v", path, version, err)
			}
			keys = append(keys, key)
		}
	}
	for i, a := range keys {
		for j, b := range keys {
			if i == j {
				continue
			}
			if a == b {
				t.Fatalf("duplicate key %q", a)
			}
			if strings.HasPrefix(b, a) {
				t.Errorf("key %q is a prefix of %q", a, b)
			}
		}
	}
}

func TestList(t *testing.T) {
	tests := []struct {
		name     string
		versions []string
		want     []string
	}{
		{"empty", nil, nil},
		{"sorted", []string{"v1.2.0", "v1.10.0", "v1.9.0"}, []string{"v1.2.0", "v1.9.0", "v1.10.0"}},
		{"deduplicated", []string{"v1.0.0", "v1.0.0"}, []string{"v1.0.0"}},
		{"prereleases kept", []string{"v1.0.0", "v1.0.0-pre"}, []string{"v1.0.0-pre", "v1.0.0"}},
		{"pseudo-versions dropped", []string{"v1.0.0", "v0.0.0-20200101000000-abcdefabcdef"}, []string{"v1.0.0"}},
		{"non-canonical dropped", []string{"v1.0.0", "v1.0", "v1", "master", ""}, []string{"v1.0.0"}},
		{"incompatible kept", []string{"v2.0.0+incompatible"}, []string{"v2.0.0+incompatible"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := List(tt.versions); !slices.Equal(got, tt.want) {
				t.Errorf("List(%q) = %q, want %q", tt.versions, got, tt.want)
			}
		})
	}
}

func TestLatest(t *testing.T) {
	tests := []struct {
		name     string
		versions []string
		want     string
		wantOK   bool
	}{
		{"empty", nil, "", false},
		{"no canonical version", []string{"v1.0", "master"}, "", false},
		{"highest release", []string{"v1.2.0", "v1.10.0", "v1.9.0"}, "v1.10.0", true},
		{"release beats prerelease", []string{"v1.0.0", "v1.1.0-pre"}, "v1.0.0", true},
		{"prerelease when no release", []string{"v1.1.0-pre", "v1.1.0-pre.2"}, "v1.1.0-pre.2", true},
		{"pseudo-version last", []string{"v0.0.0-20200101000000-abcdefabcdef", "v0.1.0"}, "v0.1.0", true},
		{"only pseudo-versions", []string{"v0.0.0-20200101000000-abcdefabcdef"}, "v0.0.0-20200101000000-abcdefabcdef", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := Latest(tt.versions)
			if got != tt.want || ok != tt.wantOK {
				t.Errorf("Latest(%q) = %q, %v, want %q, %v", tt.versions, got, ok, tt.want, tt.wantOK)
			}
		})
	}
}

func TestIndexable(t *testing.T) {
	tests := []struct {
		mv   module.Version
		want bool
	}{
		{module.Version{Path: "example.com/a", Version: "v1.0.0"}, true},
		{module.Version{Path: "example.com/a", Version: "v2.0.0+incompatible"}, true},
		{module.Version{Path: "example.com/a", Version: "v0.0.0-20200101000000-abcdefabcdef"}, true},
		{module.Version{Path: "example.com/a", Version: "v1.0"}, false},
		{module.Version{Path: "example.com/a", Version: "master"}, false},
		{module.Version{Path: "example.com/a", Version: ""}, false},
		{module.Version{Path: "example.com/a@b", Version: "v1.0.0"}, false},
	}
	for _, tt := range tests {
		if got := indexable(tt.mv); got != tt.want {
			t.Errorf("indexable(%v) = %v, want %v", tt.mv, got, tt.want)
		}
	}
}
