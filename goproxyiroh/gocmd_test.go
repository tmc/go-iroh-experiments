package goproxyiroh

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testMain = `package main

import "example.com/fixture"

func main() { println(fixture.Hello()) }
`

// TestGoCommand is the acceptance test for "an unmodified go command": it
// points GOPROXY at gateway B, whose own upstream fails every request, and
// builds a module that depends on the fixture module. Everything the go
// command downloads comes from the swarm.
func TestGoCommand(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	goCmd, err := exec.LookPath("go")
	if err != nil {
		t.Skip("go command not in PATH")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	s := newTestSwarm(t, ctx)
	// Fill the swarm through gateway A, then hand the index to B.
	if _, status := get(t, ctx, s.a, "/example.com/fixture/@v/v1.0.0.zip"); status != 200 {
		t.Fatalf("gateway A .zip = %d, want 200", status)
	}
	s.syncB(t, ctx)

	dir := t.TempDir()
	write := func(name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", fmt.Sprintf("module example.com/test\n\ngo 1.21\n\nrequire %s %s\n", fixture.Path, fixture.Version))
	write("main.go", testMain)

	home := t.TempDir()
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + home,
		"GOPROXY=" + s.b.URL,
		"GOSUMDB=off",      // the fixture is in no checksum database
		"GOFLAGS=-mod=mod", // let the go command write go.sum
		"GOWORK=off",
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GOPATH=" + filepath.Join(home, "gopath"),
		"GOMODCACHE=" + filepath.Join(home, "modcache"),
		"GOCACHE=" + filepath.Join(home, "gocache"),
	}
	// The module cache is read-only, so it must be removed by the go
	// command rather than by the temporary directory cleanup.
	t.Cleanup(func() {
		clean := exec.Command(goCmd, "clean", "-modcache")
		clean.Env = env
		if out, err := clean.CombinedOutput(); err != nil {
			t.Logf("go clean -modcache: %v\n%s", err, out)
		}
	})
	for _, args := range [][]string{{"mod", "download"}, {"build", "./..."}} {
		cmd := exec.CommandContext(ctx, goCmd, args...)
		cmd.Dir = dir
		cmd.Env = env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	for _, path := range s.dead.requests() {
		if strings.HasSuffix(path, ".info") || strings.HasSuffix(path, ".mod") || strings.HasSuffix(path, ".zip") {
			t.Errorf("the go command's gateway fetched %q upstream, want everything from the swarm", path)
		}
	}
}
