package sigstoreiroh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// testOrigin is the origin line of the synthetic logs the tests build.
const testOrigin = "example.org/tiles"

// A testLog is a synthetic tlog-tiles log: an append-only tree over
// [golang.org/x/mod/sumdb/tlog] that signs checkpoints and answers the
// tlog-tiles read API. It stands in for a real log so the tests need no
// network.
type testLog struct {
	origin    string
	signer    note.Signer
	cosigners []*Cosigner

	hashes  []tlog.Hash
	entries [][]byte
}

// newTestLog returns an empty synthetic log and its [Log] description.
func newTestLog(t *testing.T) (*testLog, Log) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return &testLog{origin: testOrigin, signer: signer}, Log{Origin: testOrigin, Verifier: verifier}
}

// cosign adds a cosigner whose timestamped signature every later checkpoint
// carries, and returns its verifier.
func (l *testLog) cosign(t *testing.T, name string, now func() time.Time) note.Verifier {
	t.Helper()
	skey, _, err := GenerateCosignerKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCosigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	c.Now = now
	l.cosigners = append(l.cosigners, c)
	return c.Verifier()
}

// add appends n entries whose contents identify their index.
func (l *testLog) add(t *testing.T, n int) {
	t.Helper()
	for range n {
		index := int64(len(l.entries))
		data := fmt.Appendf(nil, `{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"SHA2_256","digest":%q}}}}`, testDigest(index))
		hashes, err := tlog.StoredHashes(index, data, l.hashReader())
		if err != nil {
			t.Fatal(err)
		}
		l.hashes = append(l.hashes, hashes...)
		l.entries = append(l.entries, data)
	}
}

// size returns the number of entries in the log.
func (l *testLog) size() int64 { return int64(len(l.entries)) }

// checkpoint returns the signed checkpoint note for the whole log.
func (l *testLog) checkpoint(t *testing.T) []byte {
	t.Helper()
	root, err := tlog.TreeHash(l.size(), l.hashReader())
	if err != nil {
		t.Fatal(err)
	}
	text, err := tlogiroh.Checkpoint{Origin: l.origin, Tree: tlog.Tree{N: l.size(), Hash: root}}.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	signers := append([]note.Signer{l.signer}, cosignerSigners(l.cosigners)...)
	msg, err := note.Sign(&note.Note{Text: string(text)}, signers...)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

// cosignerSigners adapts cosigners to note signers.
func cosignerSigners(cosigners []*Cosigner) []note.Signer {
	signers := make([]note.Signer, len(cosigners))
	for i, c := range cosigners {
		signers[i] = c
	}
	return signers
}

// Fetch implements [Fetcher] over the tlog-tiles read API.
func (l *testLog) Fetch(ctx context.Context, path string) ([]byte, error) {
	if path == "checkpoint" {
		return nil, fmt.Errorf("%w: the test log signs checkpoints on demand", ErrNotFound)
	}
	tile, err := ParseTilePath(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	if w := tileWidthAt(l.size(), tile.L, tile.N); w != tile.W {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	if tile.L == EntryLevel {
		var bundle []byte
		for _, e := range l.entries[tile.N*tileWidth : tile.N*tileWidth+int64(tile.W)] {
			if bundle, err = AppendEntry(bundle, e); err != nil {
				return nil, err
			}
		}
		return bundle, nil
	}
	return tlog.ReadTileData(tile, l.hashReader())
}

// server serves the log over HTTP, as a real tlog-tiles log does.
func (l *testLog) server(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		if path == "checkpoint" {
			w.Write(l.checkpoint(t))
			return
		}
		data, err := l.Fetch(r.Context(), path)
		if err != nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// hashReader reads the log's own stored hashes.
func (l *testLog) hashReader() tlog.HashReader {
	return tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		hashes := make([]tlog.Hash, len(indexes))
		for i, index := range indexes {
			if index < 0 || index >= int64(len(l.hashes)) {
				return nil, fmt.Errorf("stored hash index %d out of range", index)
			}
			hashes[i] = l.hashes[index]
		}
		return hashes, nil
	})
}

// testDigest returns the base64 SHA-256 digest the entry at index carries.
func testDigest(index int64) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "artifact-%d", index))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// testDigestBytes returns the raw digest the entry at index carries.
func testDigestBytes(index int64) []byte {
	sum := sha256.Sum256(fmt.Appendf(nil, "artifact-%d", index))
	return sum[:]
}
