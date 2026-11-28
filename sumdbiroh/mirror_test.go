package sumdbiroh

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
)

func TestMirrorIngestAndDeterministicManifest(t *testing.T) {
	ctx := context.Background()
	origin := newTestOrigin(t, "sum.test.example")
	origin.addModules(t, "alpha", 0, 300) // spans full tile 0 (256) + partial tile 1 (44) + level 1

	store1, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	m1, err := NewMirror(origin.verifier, store1)
	if err != nil {
		t.Fatal(err)
	}
	st1, err := m1.Update(ctx, HTTPFetcher{Base: origin.server.URL})
	if err != nil {
		t.Fatalf("m1.Update: %v", err)
	}
	if st1.Size != 300 || st1.Lookups != 300 {
		t.Fatalf("m1 status = %+v, want size 300 and 300 lookups", st1)
	}

	// Second independent mirror ingesting the same tree must derive the exact
	// same manifest root hash.
	store2, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	m2, err := NewMirror(origin.verifier, store2)
	if err != nil {
		t.Fatal(err)
	}
	st2, err := m2.Update(ctx, HTTPFetcher{Base: origin.server.URL})
	if err != nil {
		t.Fatalf("m2.Update: %v", err)
	}
	if st1.Manifest != st2.Manifest {
		t.Fatalf("manifest mismatch: m1=%v m2=%v", st1.Manifest, st2.Manifest)
	}

	// Incremental update: add 50 more records and verify both converge again.
	origin.addModules(t, "alpha", 300, 50)
	st1b, err := m1.Update(ctx, HTTPFetcher{Base: origin.server.URL})
	if err != nil {
		t.Fatalf("m1 second update: %v", err)
	}
	st2b, err := m2.Update(ctx, HTTPFetcher{Base: origin.server.URL})
	if err != nil {
		t.Fatalf("m2 second update: %v", err)
	}
	if st1b.Size != 350 || st1b.Manifest != st2b.Manifest {
		t.Fatalf("incremental update mismatch: st1=%+v st2=%+v", st1b, st2b)
	}
}

func TestMirrorEquivocationAndRollback(t *testing.T) {
	ctx := context.Background()
	originA := newTestOrigin(t, "sum.test.example")
	originA.addModules(t, "good", 0, 100)

	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewMirror(originA.verifier, store)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m.Update(ctx, HTTPFetcher{Base: originA.server.URL}); err != nil {
		t.Fatalf("initial update: %v", err)
	}

	// 1. Same-size split view: different records signed by the same key at size 100.
	originForkSame := originA.cloneWithSameKey(t)
	originForkSame.addModules(t, "evil", 0, 100)
	_, err = m.Update(ctx, HTTPFetcher{Base: originForkSame.server.URL})
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("same-size split view error = %v, want ErrEquivocation", err)
	}
	var eqErr *EquivocationError
	if !errors.As(err, &eqErr) {
		t.Fatalf("expected *EquivocationError, got %T", err)
	}

	// 2. Overlapping-size split view: larger tree (size 150) that does NOT
	// contain originA's size-100 tree as a prefix (caught by tlog.CheckTree!).
	originForkLarger := originA.cloneWithSameKey(t)
	originForkLarger.addModules(t, "evil", 0, 150)
	_, err = m.Update(ctx, HTTPFetcher{Base: originForkLarger.server.URL})
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("overlapping-size split view error = %v, want ErrEquivocation", err)
	}

	// Also verify AdoptCheckpoint catches overlapping-size split view via tlog.CheckTree.
	forkMsg, err := originForkLarger.Signed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_, err = m.AdoptCheckpoint(ctx, forkMsg, HTTPFetcher{Base: originForkLarger.server.URL})
	if !errors.Is(err, ErrEquivocation) {
		t.Fatalf("AdoptCheckpoint overlapping split view error = %v, want ErrEquivocation", err)
	}

	// 3. Rollback: smaller tree size (50 < 100) is rejected with ErrRollback.
	originSmall := originA.cloneWithSameKey(t)
	originSmall.addModules(t, "good", 0, 50)
	_, err = m.Update(ctx, HTTPFetcher{Base: originSmall.server.URL})
	if !errors.Is(err, ErrRollback) {
		t.Fatalf("rollback error = %v, want ErrRollback", err)
	}
}

func TestMirrorRejectsTamperedTiles(t *testing.T) {
	ctx := context.Background()

	t.Run("tampered hash tile", func(t *testing.T) {
		origin := newTestOrigin(t, "sum.test.example")
		origin.addModules(t, "mod", 0, 20)

		// Corrupt level-0 partial tile.
		badTile := bytes.Repeat([]byte{0x42}, 20*tlog.HashSize)
		origin.mu.Lock()
		origin.tamperTile["/tile/8/0/000.p/20"] = badTile
		origin.mu.Unlock()

		store, _ := blobs.NewMemStore()
		m, _ := NewMirror(origin.verifier, store)
		if _, err := m.Update(ctx, HTTPFetcher{Base: origin.server.URL}); err == nil {
			t.Fatal("expected error for tampered hash tile, got nil")
		}
		if _, _, err := m.Head(); !errors.Is(err, ErrNoCheckpoint) {
			t.Fatalf("mirror should not have accepted checkpoint after tampered hash tile; Head err = %v", err)
		}
	})

	t.Run("tampered data tile", func(t *testing.T) {
		origin := newTestOrigin(t, "sum.test.example")
		origin.addModules(t, "mod", 0, 10)

		// Fetch genuine data tile and flip one byte inside a record.
		goodData, err := HTTPFetcher{Base: origin.server.URL}.Fetch(ctx, "/tile/8/data/000.p/10")
		if err != nil {
			t.Fatal(err)
		}
		badData := bytes.Clone(goodData)
		badData[0] ^= 0x01
		origin.mu.Lock()
		origin.tamperData["/tile/8/data/000.p/10"] = badData
		origin.mu.Unlock()

		store, _ := blobs.NewMemStore()
		m, _ := NewMirror(origin.verifier, store)
		if _, err := m.Update(ctx, HTTPFetcher{Base: origin.server.URL}); err == nil {
			t.Fatal("expected error for tampered data tile, got nil")
		}
		if _, _, err := m.Head(); !errors.Is(err, ErrNoCheckpoint) {
			t.Fatalf("mirror should not have accepted checkpoint after tampered data tile; Head err = %v", err)
		}
	})
}

func TestGatewayWithSumDBClient(t *testing.T) {
	origin := newTestOrigin(t, "sum.test.example")
	origin.addModules(t, "pkg", 0, 270) // 1 full tile + 1 partial tile (14)

	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	// On-demand caching mode: gateway starts empty and fetches/verifies from
	// upstream on cache miss.
	m, err := NewMirror(origin.verifier, store, WithUpstream(HTTPFetcher{Base: origin.server.URL}))
	if err != nil {
		t.Fatal(err)
	}
	gw := &Gateway{
		Mirror:    m,
		SumDBName: "sum.test.example",
		Ticket:    func() string { return "endpointtestticket" },
		Endpoint:  func() string { return "endpoint-id-test" },
		PeerCount: func() int { return 2 },
	}
	srv := httptest.NewServer(gw)
	defer srv.Close()

	// Exercise golang.org/x/mod/sumdb.Client against our gateway!
	client, ops := newTestSumDBClient(t, srv.URL, origin.vkey)
	for _, idx := range []int{0, 127, 255, 256, 269} {
		modPath := "example.com/pkg/mod" + pad4(idx)
		modVer := "v1.0." + itoa(idx)
		lines, err := client.Lookup(modPath, modVer)
		if err != nil {
			t.Fatalf("sumdb.Client.Lookup(%s@%s): %v", modPath, modVer, err)
		}
		if len(lines) != 1 || !strings.HasPrefix(lines[0], modPath+" "+modVer+" h1:") {
			t.Fatalf("unexpected lookup lines for %s@%s: %q", modPath, modVer, lines)
		}
	}
	if ops.secErr != "" {
		t.Fatalf("unexpected sumdb client security error: %s", ops.secErr)
	}

	// Test /sumdb/<name>/supported and /sumdb/<name>/latest passthrough.
	resp, err := http.Get(srv.URL + "/sumdb/sum.test.example/supported")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sumdb/sum.test.example/supported: err=%v status=%v", err, resp)
	}
	resp.Body.Close()

	resp, err = http.Get(srv.URL + "/sumdb/sum.test.example/latest")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /sumdb/sum.test.example/latest: err=%v status=%v", err, resp)
	}
	latestBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if _, err := ParseCheckpoint(latestBody, origin.verifier, DefaultOrigin); err != nil {
		t.Fatalf("parse /sumdb/.../latest: %v", err)
	}

	// Test /@ticket and /@status endpoints.
	resp, err = http.Get(srv.URL + TicketPath)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: err=%v", TicketPath, err)
	}
	tBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.TrimSpace(string(tBody)) != "endpointtestticket" {
		t.Fatalf("ticket = %q, want endpointtestticket", string(tBody))
	}

	resp, err = http.Get(srv.URL + StatusPath)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: err=%v", StatusPath, err)
	}
	var st GatewayStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	resp.Body.Close()
	if !st.Ready || st.Size != 270 || st.Peers != 2 {
		t.Fatalf("unexpected gateway status: %+v", st)
	}

	// Shut down origin and verify cached lookups still succeed purely from local blobs!
	origin.server.Close()
	client2, _ := newTestSumDBClient(t, srv.URL, origin.vkey)
	lines, err := client2.Lookup("example.com/pkg/mod0000", "v1.0.0")
	if err != nil {
		t.Fatalf("offline cached lookup after origin shutdown failed: %v", err)
	}
	if len(lines) != 1 {
		t.Fatalf("unexpected offline cached lines: %q", lines)
	}
}

func pad4(n int) string {
	s := itoa(n)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
