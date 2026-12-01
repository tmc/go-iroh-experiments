package irohtailnet

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ErrBindingMismatch is returned by [Bindings.Bind] when a device presents
// an endpoint ID other than the one it is bound to.
var ErrBindingMismatch = errors.New("tailnet device is bound to another endpoint ID")

// Bindings ties each untagged tailnet device to the first iroh endpoint ID
// it connected with, trust on first use. The key is the device's stable
// node ID, not its login: one person may run several devices, each with its
// own endpoint. Tagged devices are not bound, since an ephemeral device
// comes back with a new endpoint ID every time it starts; they are admitted
// by tag alone.
//
// Bindings are kept in a file, one "stableID endpointID login" line each,
// written atomically with mode 0600.
type Bindings struct {
	path string
	mu   sync.Mutex
	m    map[string]binding
}

type binding struct {
	endpoint string
	login    string
}

// OpenBindings reads the bindings in path, which need not exist yet. Its
// directory is created 0700.
func OpenBindings(path string) (*Bindings, error) {
	b := &Bindings{path: path, m: make(map[string]binding)}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, fmt.Errorf("open bindings: %w", err)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 {
			return nil, fmt.Errorf("open bindings: %s:%d: want stableID endpointID login", path, n)
		}
		b.m[f[0]] = binding{endpoint: f[1], login: f[2]}
	}
	return b, nil
}

// Bind records that id's device uses endpoint, if the device has no
// binding yet, and returns ErrBindingMismatch if it is bound to another.
// A tagged device is never bound. A device with no stable ID is refused.
func (b *Bindings) Bind(id Identity, endpoint string) error {
	if len(id.Tags) > 0 {
		return nil
	}
	if id.StableID == "" {
		return errors.New("tailnet device has no stable ID to bind")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if have, ok := b.m[id.StableID]; ok {
		if have.endpoint != endpoint {
			return fmt.Errorf("%w: device %s (%s) is bound to %s, presented %s", ErrBindingMismatch, id.StableID, have.login, have.endpoint, endpoint)
		}
		return nil
	}
	b.m[id.StableID] = binding{endpoint: endpoint, login: id.Login}
	if err := b.save(); err != nil {
		delete(b.m, id.StableID)
		return err
	}
	return nil
}

// save writes the bindings with b.mu held.
func (b *Bindings) save() error {
	var buf bytes.Buffer
	for sid, v := range b.m {
		fmt.Fprintf(&buf, "%s %s %s\n", sid, v.endpoint, v.login)
	}
	dir := filepath.Dir(b.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("save bindings: %w", err)
	}
	f, err := os.CreateTemp(dir, ".bindings-*")
	if err != nil {
		return fmt.Errorf("save bindings: %w", err)
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(buf.Bytes()); err != nil {
		f.Close()
		return fmt.Errorf("save bindings: %w", err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("save bindings: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("save bindings: %w", err)
	}
	if err := os.Rename(f.Name(), b.path); err != nil {
		return fmt.Errorf("save bindings: %w", err)
	}
	return nil
}
