package goproxyiroh

import (
	"fmt"
	"slices"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
)

// Index key layout. A key names one module version:
//
//	m/<escaped module path>/@v/<escaped version>/b
//
// The keys are prefix-free: module paths may not contain '@', so the "/@v/"
// infix splits every key at the same place, and versions may not contain
// '/', so no version key extends another. Prefix-freedom matters because
// iroh-docs inserts delete older entries whose keys extend the new key; the
// terminal "/b" segment is what keeps a key from being a prefix of one that
// adds a segment later.
const (
	keyPrefix   = "m/"
	keyInfix    = "/@v/"
	keyTerminal = "/b"
)

// indexKey returns the index key recording the bundle hash of mv.
func indexKey(mv module.Version) (string, error) {
	prefix, err := versionPrefix(mv.Path)
	if err != nil {
		return "", err
	}
	version, err := module.EscapeVersion(mv.Version)
	if err != nil {
		return "", fmt.Errorf("escape version: %w", err)
	}
	return prefix + version + keyTerminal, nil
}

// versionPrefix returns the index key prefix shared by every version of the
// module path.
func versionPrefix(path string) (string, error) {
	if err := module.CheckPath(path); err != nil {
		return "", fmt.Errorf("check module path: %w", err)
	}
	escaped, err := module.EscapePath(path)
	if err != nil {
		return "", fmt.Errorf("escape module path: %w", err)
	}
	return keyPrefix + escaped + keyInfix, nil
}

// keyVersion returns the unescaped version recorded by an index key under
// prefix, which must come from versionPrefix.
func keyVersion(prefix, key string) (string, bool) {
	rest, ok := strings.CutPrefix(key, prefix)
	if !ok {
		return "", false
	}
	escaped, ok := strings.CutSuffix(rest, keyTerminal)
	if !ok {
		return "", false
	}
	version, err := module.UnescapeVersion(escaped)
	if err != nil {
		return "", false
	}
	return version, true
}

// indexable reports whether mv is a module version the swarm records. The
// .info endpoint also answers queries that are not canonical versions, such
// as branch names and revisions; those resolve upstream and are never
// indexed, because only a canonical version is immutable.
func indexable(mv module.Version) bool {
	if module.CheckPath(mv.Path) != nil {
		return false
	}
	return canonical(mv.Version)
}

// canonical reports whether v is a canonical semantic version, the only
// kind of version the swarm indexes.
func canonical(v string) bool {
	return semver.IsValid(v) && module.CanonicalVersion(v) == v
}

// List returns the versions that the list endpoint reports, sorted in
// semver order: the canonical versions of versions, without
// pseudo-versions, as the GOPROXY protocol requires.
func List(versions []string) []string {
	var list []string
	for _, v := range versions {
		if !canonical(v) || module.IsPseudoVersion(v) {
			continue
		}
		list = append(list, v)
	}
	slices.SortFunc(list, semver.Compare)
	return slices.Compact(list)
}

// Latest returns the version that the @latest endpoint resolves to: the
// highest release version, or the highest pre-release version when there is
// no release. Pseudo-versions are pre-releases and so are chosen only when
// nothing else is known. Latest reports false when versions holds no
// canonical version.
func Latest(versions []string) (string, bool) {
	var release, prerelease string
	for _, v := range versions {
		if !canonical(v) {
			continue
		}
		if semver.Prerelease(v) == "" {
			if semver.Compare(v, release) > 0 {
				release = v
			}
			continue
		}
		if semver.Compare(v, prerelease) > 0 {
			prerelease = v
		}
	}
	if release != "" {
		return release, true
	}
	return prerelease, prerelease != ""
}
