package sumdbiroh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// testOrigin is an in-process Go checksum database backed by real tlog
// Merkle trees, real note signatures, and golang.org/x/mod/sumdb.NewServer.
type testOrigin struct {
	mu          sync.Mutex
	origin      string
	skey        string
	vkey        string
	signer      note.Signer
	verifier    note.Verifier
	records     [][]byte
	lookup      map[module.Version]int64
	hashes      map[int64]tlog.Hash
	tamperTile  map[string][]byte
	tamperData  map[string][]byte
	server      *httptest.Server
	sumdbServer *sumdb.Server
}

func newTestOrigin(t *testing.T, name string) *testOrigin {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatalf("generate note key: %v", err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatalf("new verifier: %v", err)
	}
	o := &testOrigin{
		origin:     DefaultOrigin,
		skey:       skey,
		vkey:       vkey,
		signer:     signer,
		verifier:   verifier,
		lookup:     make(map[module.Version]int64),
		hashes:     make(map[int64]tlog.Hash),
		tamperTile: make(map[string][]byte),
		tamperData: make(map[string][]byte),
	}
	o.sumdbServer = sumdb.NewServer(o)
	o.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.mu.Lock()
		if bad, ok := o.tamperTile[r.URL.Path]; ok {
			o.mu.Unlock()
			w.Write(bad)
			return
		}
		if bad, ok := o.tamperData[r.URL.Path]; ok {
			o.mu.Unlock()
			w.Write(bad)
			return
		}
		o.mu.Unlock()
		o.sumdbServer.ServeHTTP(w, r)
	}))
	t.Cleanup(o.server.Close)
	return o
}

// cloneWithSameKey creates a second independent origin signed by the exact
// same key, used to construct split-view / equivocating checkpoints.
func (o *testOrigin) cloneWithSameKey(t *testing.T) *testOrigin {
	t.Helper()
	o2 := &testOrigin{
		origin:     o.origin,
		skey:       o.skey,
		vkey:       o.vkey,
		signer:     o.signer,
		verifier:   o.verifier,
		lookup:     make(map[module.Version]int64),
		hashes:     make(map[int64]tlog.Hash),
		tamperTile: make(map[string][]byte),
		tamperData: make(map[string][]byte),
	}
	o2.sumdbServer = sumdb.NewServer(o2)
	o2.server = httptest.NewServer(o2.sumdbServer)
	t.Cleanup(o2.server.Close)
	return o2
}

func (o *testOrigin) addModules(t *testing.T, prefix string, start, count int) {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := start; i < start+count; i++ {
		modPath := fmt.Sprintf("example.com/%s/mod%04d", prefix, i)
		modVer := fmt.Sprintf("v1.0.%d", i)
		h1 := sha256.Sum256([]byte(modPath + "@" + modVer))
		h2 := sha256.Sum256([]byte(modPath + "@" + modVer + "/go.mod"))
		rec := []byte(fmt.Sprintf("%s %s h1:%s\n%s %s/go.mod h1:%s\n",
			modPath, modVer, base64.StdEncoding.EncodeToString(h1[:]),
			modPath, modVer, base64.StdEncoding.EncodeToString(h2[:]),
		))
		id := int64(len(o.records))
		hashes, err := tlog.StoredHashes(id, rec, o)
		if err != nil {
			t.Fatalf("tlog.StoredHashes(%d): %v", id, err)
		}
		startIdx := tlog.StoredHashIndex(0, id)
		for j, h := range hashes {
			o.hashes[startIdx+int64(j)] = h
		}
		o.records = append(o.records, rec)
		o.lookup[module.Version{Path: modPath, Version: modVer}] = id
	}
}

func (o *testOrigin) ReadHashes(indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, idx := range indexes {
		h, ok := o.hashes[idx]
		if !ok {
			return nil, fmt.Errorf("missing hash %d", idx)
		}
		out[i] = h
	}
	return out, nil
}

func (o *testOrigin) Signed(ctx context.Context) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	n := int64(len(o.records))
	h, err := tlog.TreeHash(n, o)
	if err != nil {
		return nil, err
	}
	text := FormatCheckpoint(o.origin, tlog.Tree{N: n, Hash: h})
	return note.Sign(&note.Note{Text: text}, o.signer)
}

func (o *testOrigin) ReadRecords(ctx context.Context, id, n int64) ([][]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if id < 0 || id+n > int64(len(o.records)) {
		return nil, fmt.Errorf("records %d..%d out of range (size %d)", id, id+n-1, len(o.records))
	}
	out := make([][]byte, n)
	for i := range n {
		out[i] = bytes.Clone(o.records[id+i])
	}
	return out, nil
}

func (o *testOrigin) Lookup(ctx context.Context, m module.Version) (int64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	id, ok := o.lookup[m]
	if !ok {
		return 0, os.ErrNotExist
	}
	return id, nil
}

func (o *testOrigin) ReadTileData(ctx context.Context, tile tlog.Tile) ([]byte, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	return tlog.ReadTileData(tile, o)
}

// testClientOps implements sumdb.ClientOps against an HTTP gateway URL.
type testClientOps struct {
	t      *testing.T
	base   string
	vkey   string
	mu     sync.Mutex
	config map[string][]byte
	cache  map[string][]byte
	secErr string
}

func newTestSumDBClient(t *testing.T, baseURL, vkey string) (*sumdb.Client, *testClientOps) {
	t.Helper()
	ops := &testClientOps{
		t:      t,
		base:   baseURL,
		vkey:   vkey,
		config: make(map[string][]byte),
		cache:  make(map[string][]byte),
	}
	return sumdb.NewClient(ops), ops
}

func (c *testClientOps) ReadRemote(path string) ([]byte, error) {
	resp, err := http.Get(c.base + path)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, string(body))
	}
	return body, nil
}

func (c *testClientOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(c.vkey), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.config[file]), nil
}

func (c *testClientOps) WriteConfig(file string, old, new []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !bytes.Equal(c.config[file], old) {
		return sumdb.ErrWriteConflict
	}
	c.config[file] = bytes.Clone(new)
	return nil
}

func (c *testClientOps) ReadCache(file string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if b, ok := c.cache[file]; ok {
		return bytes.Clone(b), nil
	}
	return nil, os.ErrNotExist
}

func (c *testClientOps) WriteCache(file string, data []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cache[file] = bytes.Clone(data)
}

func (c *testClientOps) Log(msg string) {}
func (c *testClientOps) SecurityError(msg string) {
	c.mu.Lock()
	c.secErr = msg
	c.mu.Unlock()
}
