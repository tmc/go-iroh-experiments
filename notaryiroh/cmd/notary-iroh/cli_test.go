package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncWriter serializes the output of the subcommands running concurrently.
type syncWriter struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

// TestCLI drives the subcommands end to end against an in-process swarm: an
// operator, two notaries, a developer signing and notarizing a file, an
// assessor accepting it, a notary revoking it, and the assessor refusing it.
func TestCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	out := new(syncWriter)
	defer func(w io.Writer) { stdout = w }(stdout)
	stdout = out

	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()
	dir := t.TempDir()
	path := func(name string) string { return filepath.Join(dir, name) }

	run := func(args ...string) error {
		cmd, ok := commands[args[0]]
		if !ok {
			return fmt.Errorf("unknown subcommand %q", args[0])
		}
		return cmd(ctx, args[1:])
	}
	mustRun := func(args ...string) {
		t.Helper()
		if err := run(args...); err != nil {
			t.Fatalf("%s: %v\n%s", strings.Join(args, " "), err, out)
		}
	}

	// Each role needs a key before the log exists.
	notaryKeys := []string{path("notary1.key"), path("notary2.key")}
	var notaryPubs []string
	for _, k := range notaryKeys {
		mustRun("keygen", "-key", k)
		notaryPubs = append(notaryPubs, lastPublicKey(t, out.String()))
	}
	mustRun("keygen", "-key", path("dev.key"))

	// The operator writes the policy and the doc ticket the others need.
	policy, ticketFile := path("policy.txt"), path("ticket.txt")
	args := []string{"operator", "-origin", "example.org/cli-test",
		"-policy", policy, "-ticket-file", ticketFile, "-notary-k", "2"}
	for _, pub := range notaryPubs {
		args = append(args, "-notary", pub)
	}
	go run(args...)
	ticket := waitForFile(t, ctx, ticketFile)

	for _, k := range notaryKeys {
		go run("notary", "-ticket", ticket, "-policy", policy, "-key", k)
	}

	// The developer signs a file, notarizes it, and staples the ticket.
	file := path("tool")
	if err := os.WriteFile(file, []byte("#!/bin/sh\necho hello\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	mustRun("codesign", "-key", path("dev.key"), file)
	if _, err := os.Stat(file + ".sig"); err != nil {
		t.Fatal(err)
	}
	cache := path("cache")
	mustRun("notarize", "-ticket", ticket, "-policy", policy, "-key", path("dev.key"),
		"-cache", cache, "-wait", "120s", file)
	mustRun("staple", "-cache", cache, file)
	if _, err := os.Stat(file + ".ticket"); err != nil {
		t.Fatal(err)
	}

	// Gatekeeper accepts it.
	mustRun("assess", "-ticket", ticket, "-policy", policy, "-head", path("head.note"), file)
	if !strings.Contains(out.String(), "accepted: "+file) {
		t.Fatalf("assess did not accept the file:\n%s", out)
	}

	// A notary revokes it and Gatekeeper refuses it.
	cdhash := cdhashOf(t, file)
	mustRun("revoke", "-ticket", ticket, "-policy", policy, "-key", notaryKeys[0],
		"-reason", "test revocation", "-settle", "3s", cdhash)
	var err error
	for i := 0; i < 60; i++ {
		if err = run("assess", "-ticket", ticket, "-policy", policy, "-head", path("head.note"), file); err != nil {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if err == nil {
		t.Fatalf("assess accepted a revoked file:\n%s", out)
	}
	if !strings.Contains(err.Error(), "test revocation") {
		t.Fatalf("assess error = %v, want the revocation reason", err)
	}
}

// lastPublicKey returns the last public key keygen printed.
func lastPublicKey(t *testing.T, out string) string {
	t.Helper()
	var last string
	for line := range strings.Lines(out) {
		if _, v, ok := strings.Cut(strings.TrimSpace(line), "public key: "); ok {
			last = strings.TrimSpace(v)
		}
	}
	if last == "" {
		t.Fatalf("keygen printed no public key:\n%s", out)
	}
	return last
}

// waitForFile waits for the operator to write name and returns its
// contents.
func waitForFile(t *testing.T, ctx context.Context, name string) string {
	t.Helper()
	for {
		if data, err := os.ReadFile(name); err == nil && len(data) > 1 {
			return strings.TrimSpace(string(data))
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", name)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// cdhashOf returns the hex cdhash of the file, as codesign prints it.
func cdhashOf(t *testing.T, name string) string {
	t.Helper()
	id, err := identityOf(name)
	if err != nil {
		t.Fatal(err)
	}
	return fmt.Sprintf("%x", id.CDHash)
}
