package irohtailnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"

	"tailscale.com/ipn/store/mem"
	"tailscale.com/tsnet"
)

// A PodConfig describes a device that cannot log in interactively, such as
// a Kubernetes pod. It joins the tailnet with an auth key read from a file,
// as an ephemeral device whose state is kept only in memory, and must come
// up carrying Tag.
type PodConfig struct {
	// Hostname is the device's name on the tailnet.
	Hostname string
	// AuthKeyFile holds the auth key. It must not be readable by other
	// users. Create the key ephemeral, pre-approved and tagged with Tag.
	AuthKeyFile string
	// Tag is the tag the device must carry once up, such as
	// "tag:agentirc-pod". A key that does not apply it, such as one owned
	// by a user, is refused.
	Tag string
	// Dir is tsnet's working directory. It holds no credential; the
	// device's state is in memory.
	Dir string
	// ControlURL overrides the coordination server, for tests.
	ControlURL string
	// Logf receives tsnet's diagnostics; nil discards them.
	Logf func(format string, args ...any)
}

// StartPod brings up the device cfg describes and returns its server.
//
// It refuses to start if a tsnet credential is set in the environment
// ([CheckEnv]): the key is taken from AuthKeyFile only. The device is
// always ephemeral, so the tailnet forgets it once it goes away, and keeps
// its state in memory. Once up, StartPod shuts the device down and returns
// an error unless it carries Tag. The key is never logged.
func StartPod(ctx context.Context, cfg PodConfig) (*tsnet.Server, error) {
	if err := CheckEnv(os.Getenv); err != nil {
		return nil, fmt.Errorf("start pod: %w", err)
	}
	if cfg.Tag == "" || len(cfg.Tag) <= len("tag:") || cfg.Tag[:4] != "tag:" {
		return nil, fmt.Errorf("start pod: tag %q: want tag:NAME", cfg.Tag)
	}
	authKey, err := readKeyFile(cfg.AuthKeyFile)
	if err != nil {
		return nil, fmt.Errorf("start pod: %w", err)
	}
	logf := cfg.Logf
	if logf == nil {
		logf = func(string, ...any) {}
	}
	s := &tsnet.Server{
		Hostname:      cfg.Hostname,
		Dir:           cfg.Dir,
		ControlURL:    cfg.ControlURL,
		Store:         new(mem.Store),
		Ephemeral:     true,
		AuthKey:       authKey,
		AdvertiseTags: []string{cfg.Tag},
		Logf:          logf,
		UserLogf:      logf,
	}
	st, err := s.Up(ctx)
	s.AuthKey = ""
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("start pod: up: %w", err)
	}
	if st.Self == nil || st.Self.Tags == nil || !slices.Contains(st.Self.Tags.AsSlice(), cfg.Tag) {
		s.Close()
		return nil, fmt.Errorf("start pod: device came up without %s; the auth key must be tagged %s, not owned by a user", cfg.Tag, cfg.Tag)
	}
	return s, nil
}

// readKeyFile reads an auth key from path, refusing a file other users can
// read.
func readKeyFile(path string) (string, error) {
	if path == "" {
		return "", errors.New("no auth key file")
	}
	fi, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("auth key file: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("auth key file %s is not a regular file", path)
	}
	if fi.Mode().Perm()&0o007 != 0 {
		return "", fmt.Errorf("auth key file %s has mode %v; other users can read it, use 0400 or 0600", path, fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("auth key file: %w", err)
	}
	b = bytes.TrimSpace(b)
	if len(b) == 0 {
		return "", fmt.Errorf("auth key file %s is empty", path)
	}
	return string(b), nil
}
