package irohtailnet

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReadKeyFile(t *testing.T) {
	dir := t.TempDir()
	write := func(name, s string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(s), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if k, err := readKeyFile(write("ok", "tskey-auth-x\n", 0o400)); err != nil || k != "tskey-auth-x" {
		t.Errorf("0400 key = %q, %v", k, err)
	}
	if _, err := readKeyFile(write("world", "tskey-auth-x", 0o644)); err == nil {
		t.Error("world-readable key file accepted")
	}
	if _, err := readKeyFile(write("empty", " \n", 0o600)); err == nil {
		t.Error("empty key file accepted")
	}
	if _, err := readKeyFile(dir); err == nil {
		t.Error("directory accepted as key file")
	}
	if _, err := readKeyFile(""); err == nil {
		t.Error("empty path accepted")
	}
	if _, err := readKeyFile(write("secret", "tskey-auth-SECRET", 0o644)); err != nil && strings.Contains(err.Error(), "SECRET") {
		t.Errorf("error repeats the key: %v", err)
	}
}

func TestStartPodRefusesEnv(t *testing.T) {
	t.Setenv("TS_AUTHKEY", "tskey-auth-from-env")
	_, err := StartPod(context.Background(), PodConfig{Hostname: "pod", Tag: "tag:agentirc-pod", AuthKeyFile: "/nonexistent"})
	if err == nil || !strings.Contains(err.Error(), "TS_AUTHKEY") {
		t.Fatalf("StartPod with TS_AUTHKEY set = %v, want a refusal naming it", err)
	}
}
