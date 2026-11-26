package torrentiroh

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
)

// addFixture adds a small tree to c and returns its torrent id.
func addFixture(t *testing.T, c *Client, name string, body []byte) blobs.Hash {
	t.Helper()
	dir := writeTree(t, map[string][]byte{name: body})
	magnet, err := c.Add(context.Background(), []string{dir}, AddOptions{})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	return magnet.Manifest
}

// hasBlob reports whether the store still holds hash.
func hasBlob(t *testing.T, c *Client, hash blobs.Hash) bool {
	t.Helper()
	st, err := c.store.BlobStatus(context.Background(), hash)
	if err != nil {
		t.Fatal(err)
	}
	return st.IsComplete()
}

// TestCollectKeepsPinnedReleasesExpired covers the retention rules: an active
// download and an unexpired deadline survive a sweep, and content whose last
// pin has expired is released.
func TestCollectKeepsPinnedReleasesExpired(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)

	active := addFixture(t, c, "active.bin", testContent(1000))
	deadline := addFixture(t, c, "deadline.bin", testContent(1001))
	expired := addFixture(t, c, "expired.bin", testContent(1002))

	// Add pins the torrent for seeding; replace those with the pins under
	// test so each torrent has exactly one reason to be retained.
	for _, id := range []blobs.Hash{active, deadline, expired} {
		if err := c.Unpin(id, PinSeed); err != nil {
			t.Fatal(err)
		}
	}
	now := time.Now()
	if err := c.Pin(active, PinActive, time.Time{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Pin(deadline, PinUntil, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.Pin(expired, PinUntil, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}

	activePiece := mustManifest(t, c, active).Files[0].Pieces[0]
	deadlinePiece := mustManifest(t, c, deadline).Files[0].Pieces[0]
	expiredPiece := mustManifest(t, c, expired).Files[0].Pieces[0]

	got, err := c.Collect(ctx, CollectOptions{Now: now})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if got.ExpiredPins != 1 {
		t.Errorf("ExpiredPins = %d, want 1", got.ExpiredPins)
	}
	if !slices.Contains(got.Released, expired) {
		t.Errorf("Released = %v, want the expired torrent", got.Released)
	}
	if slices.Contains(got.Released, active) || slices.Contains(got.Released, deadline) {
		t.Errorf("Released = %v, want only the expired torrent", got.Released)
	}
	if !hasBlob(t, c, activePiece) {
		t.Error("an active download's piece was collected")
	}
	if !hasBlob(t, c, deadlinePiece) {
		t.Error("a deadline-pinned piece was collected")
	}
	if hasBlob(t, c, expiredPiece) {
		t.Error("an expired unpinned piece survived collection")
	}
	if _, ok := c.Manifest(expired); ok {
		t.Error("a released torrent is still known")
	}
}

// TestCollectSeedQuota checks that a byte quota releases seeds
// least-recently-served first and never touches an active download.
func TestCollectSeedQuota(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	old := addFixture(t, c, "old.bin", testContent(4000))
	recent := addFixture(t, c, "recent.bin", testContent(4001))
	busy := addFixture(t, c, "busy.bin", testContent(4002))
	if err := c.Pin(busy, PinActive, time.Time{}); err != nil {
		t.Fatal(err)
	}

	now := time.Now()
	if err := c.markServed(old, now.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := c.markServed(recent, now); err != nil {
		t.Fatal(err)
	}

	// A quota of one torrent's worth releases exactly the older seed.
	st, err := c.Status(recent)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Collect(ctx, CollectOptions{Now: now, SeedQuotaBytes: st.HaveBytes})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}
	if !slices.Contains(got.Released, old) {
		t.Fatalf("Released = %v, want the least recently served seed", got.Released)
	}
	if slices.Contains(got.Released, recent) {
		t.Errorf("the more recently served seed was released")
	}
	if slices.Contains(got.Released, busy) {
		t.Errorf("a quota released an active download")
	}
}

// TestTrackerMessageCannotPin is the retention half of "a tracker is not an
// authority": answering availability queries, however many arrive, never
// creates a reason to keep bytes.
func TestTrackerMessageCannotPin(t *testing.T) {
	ctx := context.Background()
	c := newTestClient(t)
	id := addFixture(t, c, "shared.bin", testContent(2000))
	if err := c.Unpin(id, PinSeed); err != nil {
		t.Fatal(err)
	}

	// Answer availability queries for this torrent and for one nobody has.
	var unknown blobs.Hash
	unknown[0] = 0xaa
	for range 5 {
		if _, _, _, ok, err := c.Have(ctx, id); err != nil || !ok {
			t.Fatalf("Have: ok=%v err=%v", ok, err)
		}
		if _, _, _, ok, err := c.Have(ctx, unknown); err != nil || ok {
			t.Fatalf("Have(unknown): ok=%v err=%v", ok, err)
		}
	}
	pins, err := c.Pins(id)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins) != 0 {
		t.Fatalf("answering queries created pins: %v", pins)
	}
	if pins, err := c.Pins(unknown); err != nil || len(pins) != 0 {
		t.Fatalf("an unknown manifest gained pins: %v (%v)", pins, err)
	}

	// A protocol request for the unknown torrent is answered with an empty
	// bitfield and nothing is retained for it.
	resp := serveHave(t, c, unknown)
	if resp.PieceCount != 0 || len(resp.Bits) != 0 {
		t.Fatalf("unknown manifest answered with %d pieces", resp.PieceCount)
	}

	piece := mustManifest(t, c, id).Files[0].Pieces[0]
	if _, err := c.Collect(ctx, CollectOptions{Now: time.Now()}); err != nil {
		t.Fatal(err)
	}
	if hasBlob(t, c, piece) {
		t.Fatal("content with no pin survived collection")
	}
}

// serveHave runs one availability exchange over an in-memory stream.
func serveHave(t *testing.T, c *Client, manifest blobs.Hash) HaveResponse {
	t.Helper()
	req := HaveRequest{Manifest: manifest}
	req.Nonce[0] = 1
	s := &memStream{in: bytes.NewReader(req.marshal())}
	if err := (Handler{Source: c}).serve(context.Background(), s); err != nil {
		t.Fatalf("serve: %v", err)
	}
	resp, err := parseHaveResponse(s.out.Bytes(), req, 0)
	if err != nil {
		t.Fatalf("parse response: %v", err)
	}
	return resp
}

// memStream is a one-shot request/response stream over memory.
type memStream struct {
	in  *bytes.Reader
	out bytes.Buffer
}

func (s *memStream) Read(p []byte) (int, error)  { return s.in.Read(p) }
func (s *memStream) Write(p []byte) (int, error) { return s.out.Write(p) }
func (s *memStream) Close() error                { return nil }

// mustManifest returns a known manifest or fails the test.
func mustManifest(t *testing.T, c *Client, id blobs.Hash) Manifest {
	t.Helper()
	m, ok := c.Manifest(id)
	if !ok {
		t.Fatalf("torrent %v is not known", id.Short())
	}
	return m
}

// TestAdoptResumesFromStore checks that a new client over the same store
// rediscovers what is held, which is what makes a restart resume rather than
// start over.
func TestAdoptResumesFromStore(t *testing.T) {
	store := newTestStore(t)
	c := newTestClientOn(t, store, nil, nil)
	body := testContent(MinPieceSize + 7)
	id := addFixture(t, c, "a.bin", body)

	again, err := NewClient(store, nil, nil, testPolicy())
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	st, err := again.Status(id)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Known || !st.Complete {
		t.Fatalf("status after restart = %+v, want a known complete torrent", st)
	}
	if st.TotalSize != uint64(len(body)) {
		t.Errorf("TotalSize = %d, want %d", st.TotalSize, len(body))
	}
}

// TestStatusIsLocalOnly checks that Status reports nothing for a torrent this
// store does not have, rather than reaching out to find one.
func TestStatusIsLocalOnly(t *testing.T) {
	c := newTestClient(t)
	var unknown blobs.Hash
	unknown[3] = 9
	st, err := c.Status(unknown)
	if err != nil {
		t.Fatal(err)
	}
	if st.Known || st.Complete || st.PieceCount != 0 {
		t.Fatalf("status of an unknown torrent = %+v", st)
	}
}

// TestSeedStopsAtDeadline checks that a seed with a deadline stops at that
// deadline rather than at the end of an announcement interval.
func TestSeedStopsAtDeadline(t *testing.T) {
	c := newTestClientOn(t, newTestStore(t), &fakeDiscovery{}, nil)
	id := addFixture(t, c, "a.bin", []byte("x"))
	start := time.Now()
	if err := c.Seed(context.Background(), id, SeedOptions{Until: start.Add(50 * time.Millisecond)}); err != nil {
		t.Fatalf("Seed: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("Seed returned after %v, want about 50ms", elapsed)
	}
}

// TestSeedWithoutDiscovery checks the error path rather than a silent no-op.
func TestSeedWithoutDiscovery(t *testing.T) {
	c := newTestClient(t)
	id := addFixture(t, c, "a.bin", []byte("x"))
	err := c.Seed(context.Background(), id, SeedOptions{})
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("Seed returned %v, want an error about discovery", err)
	}
}
