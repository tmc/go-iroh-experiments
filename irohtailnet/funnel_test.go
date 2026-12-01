package irohtailnet

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoFunnel fails if any Go file in this module calls tsnet's Funnel
// listener. Funnel takes connections from the internet that Tailscale names
// no one for; nothing here may open one.
func TestNoFunnel(t *testing.T) {
	banned := "Listen" + "Funnel"
	n := 0
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") {
			return nil
		}
		n++
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), banned) {
			t.Errorf("%s mentions %s", path, banned)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 10 {
		t.Fatalf("scanned %d Go files; the walk missed the module", n)
	}
}
