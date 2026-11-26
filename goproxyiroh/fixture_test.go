package goproxyiroh

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

// The fixture module the tests publish through the swarm. It exists only in
// the test's upstream proxy and in no checksum database, so the go command
// test runs with GOSUMDB and GONOSUMDB off for it.
var fixture = module.Version{Path: "example.com/fixture", Version: "v1.0.0"}

const fixtureSource = `// Package fixture is served through a goproxyiroh swarm.
package fixture

// Hello returns a greeting.
func Hello() string { return "hello from the swarm" }
`

// newFixtureFiles returns the three proxy files of the fixture module,
// with a real module zip the go command can unpack.
func newFixtureFiles(t *testing.T) Files {
	t.Helper()
	dir := t.TempDir()
	gomod := fmt.Sprintf("module %s\n\ngo 1.21\n", fixture.Path)
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", gomod)
	write("fixture.go", fixtureSource)

	var zip bytes.Buffer
	if err := modzip.CreateFromDir(&zip, fixture, dir); err != nil {
		t.Fatalf("create module zip: %v", err)
	}
	return Files{
		Info: fmt.Appendf(nil, `{"Version":%q,"Time":"2020-01-01T00:00:00Z"}`, fixture.Version),
		Mod:  []byte(gomod),
		Zip:  zip.Bytes(),
	}
}

// An upstream is a proxy standing in for proxy.golang.org. It serves a
// fixed set of paths and records every request, so a test can show that a
// gateway answered from the swarm without asking it.
type upstream struct {
	*httptest.Server

	mu    sync.Mutex
	log   []string
	files map[string][]byte // nil serves 500 to every request
}

// newUpstream returns a proxy serving one module version.
func newUpstream(t *testing.T, files Files) *upstream {
	t.Helper()
	escaped, err := module.EscapePath(fixture.Path)
	if err != nil {
		t.Fatal(err)
	}
	prefix := "/" + escaped + "/@v/"
	u := &upstream{files: map[string][]byte{
		prefix + "list":                    []byte(fixture.Version + "\n"),
		prefix + fixture.Version + ".info": files.Info,
		prefix + fixture.Version + ".mod":  files.Mod,
		prefix + fixture.Version + ".zip":  files.Zip,
		"/" + escaped + "/@latest":         files.Info,
	}}
	u.start(t)
	return u
}

// newFailingUpstream returns a proxy that fails every request, standing in
// for a gateway with no working upstream at all.
func newFailingUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{}
	u.start(t)
	return u
}

func (u *upstream) start(t *testing.T) {
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.log = append(u.log, r.URL.Path)
		body, ok := u.files[r.URL.Path]
		u.mu.Unlock()
		switch {
		case u.files == nil:
			http.Error(w, "upstream is down", http.StatusInternalServerError)
		case !ok:
			http.Error(w, "not found", http.StatusNotFound)
		default:
			w.Write(body)
		}
	}))
	t.Cleanup(u.Close)
}

// requests returns the paths the proxy has been asked for.
func (u *upstream) requests() []string {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.log)
}

// serve adds a path to the proxy.
func (u *upstream) serve(path string, body []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.files[path] = body
}
