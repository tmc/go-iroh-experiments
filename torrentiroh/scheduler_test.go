package torrentiroh

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// fakePeer is one peer in a network-free download: what it holds, whether it
// can be reached, and which piece it lies about.
type fakePeer struct {
	addr        netaddr.EndpointAddr
	has         []int // piece indexes held
	unreachable bool
	corrupt     int // piece index served as wrong bytes, or -1
	generation  uint64
	delay       time.Duration
}

// fakeFetcher answers availability and blob requests from a fixed set of
// peers, recording what was asked of whom. It replaces the network so
// scheduling, verification, and retry can be tested exactly.
type fakeFetcher struct {
	m     Manifest
	peers []*fakePeer

	mu         sync.Mutex
	requests   map[key.EndpointID][]int // pieces requested, in order
	inflight   int
	peak       int
	perPeak    map[key.EndpointID]int
	perFlight  map[key.EndpointID]int
	haveCalls  int
	closeCalls int
}

func newFakeFetcher(m Manifest, peers ...*fakePeer) *fakeFetcher {
	return &fakeFetcher{
		m:         m,
		peers:     peers,
		requests:  make(map[key.EndpointID][]int),
		perPeak:   make(map[key.EndpointID]int),
		perFlight: make(map[key.EndpointID]int),
	}
}

func (f *fakeFetcher) peer(id key.EndpointID) *fakePeer {
	for _, p := range f.peers {
		if p.addr.ID == id {
			return p
		}
	}
	return nil
}

func (f *fakeFetcher) have(_ context.Context, addr netaddr.EndpointAddr, _ blobs.Hash, pieces int) (HaveResponse, error) {
	f.mu.Lock()
	f.haveCalls++
	f.mu.Unlock()
	p := f.peer(addr.ID)
	if p == nil || p.unreachable {
		return HaveResponse{}, fmt.Errorf("%w: %v", errUnreachable, addr.ID.Short())
	}
	bits := NewBitfield(pieces)
	for _, i := range p.has {
		bits.Set(i)
	}
	return HaveResponse{PieceCount: uint32(pieces), Generation: p.generation, Bits: bits}, nil
}

func (f *fakeFetcher) blob(ctx context.Context, addr netaddr.EndpointAddr, hash blobs.Hash, maxLen uint64) ([]byte, error) {
	p := f.peer(addr.ID)
	if p == nil || p.unreachable {
		return nil, fmt.Errorf("%w: %v", errUnreachable, addr.ID.Short())
	}
	index := slices.IndexFunc(f.m.Pieces(), func(ref PieceRef) bool { return ref.Hash == hash })
	if index < 0 {
		return nil, errors.New("no such piece")
	}
	f.mu.Lock()
	f.requests[addr.ID] = append(f.requests[addr.ID], index)
	f.inflight++
	f.perFlight[addr.ID]++
	f.peak = max(f.peak, f.inflight)
	f.perPeak[addr.ID] = max(f.perPeak[addr.ID], f.perFlight[addr.ID])
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.inflight--
		f.perFlight[addr.ID]--
		f.mu.Unlock()
	}()
	if p.delay > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(p.delay):
		}
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if !slices.Contains(p.has, index) {
		return nil, blobs.ErrBlobNotFound
	}
	if p.corrupt == index {
		return []byte("not the piece you asked for"), nil
	}
	ref := f.m.Pieces()[index]
	return f.content(ref), nil
}

// content returns the true bytes of one piece from the fixture.
func (f *fakeFetcher) content(ref PieceRef) []byte {
	body := fixtureContent[f.m.Files[ref.File].Path]
	return body[ref.Offset : ref.Offset+ref.Length]
}

func (f *fakeFetcher) close() {
	f.mu.Lock()
	f.closeCalls++
	f.mu.Unlock()
}

// fixtureContent is the content behind the manifest the fake fetcher serves.
var fixtureContent map[string][]byte

// fakeDiscovery yields a fixed peer list and records announcements.
type fakeDiscovery struct {
	peers []netaddr.EndpointAddr
	fail  error

	mu        sync.Mutex
	announced []bool
}

func (d *fakeDiscovery) Announce(_ context.Context, _ blobs.Hash, complete bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.announced = append(d.announced, complete)
	return nil
}

func (d *fakeDiscovery) Find(context.Context, blobs.Hash, bool) iter.Seq2[netaddr.EndpointAddr, error] {
	return func(yield func(netaddr.EndpointAddr, error) bool) {
		if d.fail != nil {
			if !yield(netaddr.EndpointAddr{}, d.fail) {
				return
			}
		}
		for _, p := range d.peers {
			if !yield(p, nil) {
				return
			}
		}
	}
}

// splitFixture builds a manifest whose pieces can be handed out to peers, and
// records its content for the fake fetcher.
func splitFixture(t *testing.T) Manifest {
	t.Helper()
	large := testContent(MinPieceSize*4 + 11)
	small := testContent(MinPieceSize/2 + 3)
	fixtureContent = map[string][]byte{"dir/large.bin": large, "small.bin": small}
	m, err := NewManifest(MinPieceSize, []File{
		testFile(t, "dir/large.bin", ModeRegular, large, MinPieceSize),
		testFile(t, "small.bin", ModeRegular, small, MinPieceSize),
	})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// bitsFor returns a bitfield with the named pieces set.
func bitsFor(n int, have ...int) Bitfield {
	b := NewBitfield(n)
	for _, i := range have {
		b.Set(i)
	}
	return b
}

// TestSchedulerRarestFirst checks the core scheduling rule: the piece the
// fewest peers hold is requested first, and ties fall back to manifest order.
func TestSchedulerRarestFirst(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	a := testEndpointAddr(t, 1, 1)
	b := testEndpointAddr(t, 40, 2)
	rare := testEndpointAddr(t, 80, 3)

	policy := DefaultPolicy()
	policy.MaxRequestsPerPeer = 1
	policy.MaxConcurrentRequests = 1

	// With every peer holding everything, no piece is rarer than another and
	// the tie falls to manifest order.
	tie := newScheduler(m, NewBitfield(n), policy)
	for _, addr := range []netaddr.EndpointAddr{a, b} {
		if err := tie.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, all...)}); err != nil {
			t.Fatal(err)
		}
	}
	piece, _, ok := tie.next()
	if !ok {
		t.Fatal("next returned nothing")
	}
	if piece != 0 {
		t.Fatalf("tie broke to piece %d, want manifest order", piece)
	}

	// Now two peers hold everything but the last piece, which only one peer
	// has. That piece is scheduled first however late it is in the manifest.
	s := newScheduler(m, NewBitfield(n), policy)
	for _, addr := range []netaddr.EndpointAddr{a, b} {
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, all[:n-1]...)}); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.observe(rare, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, n-1)}); err != nil {
		t.Fatal(err)
	}
	piece, p, ok := s.next()
	if !ok {
		t.Fatal("next returned nothing")
	}
	if piece != n-1 {
		t.Fatalf("rarest piece = %d, want %d", piece, n-1)
	}
	if p.addr.ID != rare.ID {
		t.Fatalf("rarest piece came from %v, want its only holder", p.addr.ID.Short())
	}
}

// TestSchedulerDeterministic checks that the same inputs produce the same
// plan, so a scheduling failure can be reproduced.
func TestSchedulerDeterministic(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	plan := func() []int {
		s := newScheduler(m, NewBitfield(n), DefaultPolicy())
		for i, seed := range []byte{1, 40, 80} {
			addr := testEndpointAddr(t, seed, uint16(i+1))
			if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, i, i+1, i+2)}); err != nil {
				t.Fatal(err)
			}
		}
		var order []int
		for {
			piece, _, ok := s.next()
			if !ok {
				return order
			}
			order = append(order, piece)
		}
	}
	first := plan()
	for range 5 {
		if got := plan(); !slices.Equal(got, first) {
			t.Fatalf("scheduling is not deterministic: %v then %v", first, got)
		}
	}
}

// TestSchedulerPeerTieBreak checks the peer preference order: fewest requests
// in flight, then the most recent success, then the lower endpoint key.
func TestSchedulerPeerTieBreak(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	low := testEndpointAddr(t, 1, 1)
	high := testEndpointAddr(t, 200, 2)
	if low.ID.Compare(high.ID) > 0 {
		low, high = high, low
	}
	policy := DefaultPolicy()
	s := newScheduler(m, NewBitfield(n), policy)
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	for _, addr := range []netaddr.EndpointAddr{low, high} {
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, all...)}); err != nil {
			t.Fatal(err)
		}
	}
	// Everything else equal, the lower key wins.
	if p := s.pick(0); p.addr.ID != low.ID {
		t.Fatalf("tie broke to %v, want the lower key", p.addr.ID.Short())
	}
	// A more recent success wins over key order.
	s.peers[high.ID].lastSuccess = time.Now()
	if p := s.pick(0); p.addr.ID != high.ID {
		t.Fatalf("recent success lost the tie")
	}
	// In-flight count wins over both.
	s.peers[high.ID].inflight = 1
	if p := s.pick(0); p.addr.ID != low.ID {
		t.Fatalf("busier peer was preferred")
	}
}

// TestSchedulerRejectsBadObservations covers the availability claims a client
// must not act on.
func TestSchedulerRejectsBadObservations(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	addr := testEndpointAddr(t, 1, 1)
	s := newScheduler(m, NewBitfield(n), DefaultPolicy())

	t.Run("wrong piece count", func(t *testing.T) {
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n + 1), Bits: NewBitfield(n + 1)}); err == nil {
			t.Fatal("observe accepted a claim of the wrong piece count")
		}
	})
	t.Run("wrong bitfield length", func(t *testing.T) {
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: NewBitfield(n + 8)}); err == nil {
			t.Fatal("observe accepted a bitfield of the wrong length")
		}
	})
	t.Run("regressing generation", func(t *testing.T) {
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Generation: 5, Bits: NewBitfield(n)}); err != nil {
			t.Fatal(err)
		}
		if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Generation: 4, Bits: NewBitfield(n)}); err == nil {
			t.Fatal("observe accepted a generation that went backwards")
		}
	})
}

// TestSchedulerScoreBounds checks that a peer's local score is bounded in both
// directions and that a peer at the floor stops being selected.
func TestSchedulerScoreBounds(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	addr := testEndpointAddr(t, 1, 1)
	policy := DefaultPolicy()
	policy.MaxPieceAttempts = 1000
	s := newScheduler(m, NewBitfield(n), policy)
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, all...)}); err != nil {
		t.Fatal(err)
	}
	p := s.peers[addr.ID]
	for range 100 {
		if err := s.fail(0, p, false); err != nil {
			t.Fatal(err)
		}
	}
	if p.score != policy.MinPeerScore {
		t.Fatalf("score = %d, want the floor %d", p.score, policy.MinPeerScore)
	}
	if s.pick(0) != nil {
		t.Fatal("a peer at the score floor was still selected")
	}
	for range 100 {
		p.score = policy.MaxPeerScore
		s.succeed(1, p, time.Now())
	}
	if p.score != policy.MaxPeerScore {
		t.Fatalf("score = %d, want the ceiling %d", p.score, policy.MaxPeerScore)
	}
}

// TestSchedulerPieceAttemptsBounded checks that a piece no peer can actually
// serve fails the download instead of being retried forever.
func TestSchedulerPieceAttemptsBounded(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	addr := testEndpointAddr(t, 1, 1)
	policy := DefaultPolicy()
	policy.MinPeerScore = -1000
	s := newScheduler(m, NewBitfield(n), policy)
	if err := s.observe(addr, HaveResponse{PieceCount: uint32(n), Bits: bitsFor(n, 0)}); err != nil {
		t.Fatal(err)
	}
	p := s.peers[addr.ID]
	var err error
	for i := 0; i < policy.MaxPieceAttempts && err == nil; i++ {
		err = s.fail(0, p, false)
	}
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("fail returned %v, want an incomplete error", err)
	}
}

// TestDownloadFromPartialPeers is the core swarming case, without a network:
// two peers each hold half the pieces and neither holds a whole file.
func TestDownloadFromPartialPeers(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	even := &fakePeer{addr: testEndpointAddr(t, 1, 1), corrupt: -1}
	odd := &fakePeer{addr: testEndpointAddr(t, 40, 2), corrupt: -1}
	for i := range n {
		if i%2 == 0 {
			even.has = append(even.has, i)
		} else {
			odd.has = append(odd.has, i)
		}
	}
	f := newFakeFetcher(m, even, odd)
	disc := &fakeDiscovery{peers: []netaddr.EndpointAddr{even.addr, odd.addr}}
	c := newTestClientOn(t, newTestStore(t), disc, nil)
	c.makeFetcher = func() fetcher { return f }

	id := storeManifestOnly(t, c, m)
	dst := filepath.Join(t.TempDir(), "out")
	if err := c.Get(context.Background(), Magnet{Manifest: id}, dst, GetOptions{}); err != nil {
		t.Fatalf("Get: %v", err)
	}
	checkTree(t, dst, fixtureContent)

	st, err := c.Status(id)
	if err != nil {
		t.Fatal(err)
	}
	if !st.Complete {
		t.Fatalf("status = %+v, want complete", st)
	}
	// The download announced partial before it announced complete.
	disc.mu.Lock()
	defer disc.mu.Unlock()
	if len(disc.announced) < 2 || disc.announced[0] || !disc.announced[len(disc.announced)-1] {
		t.Fatalf("announcements = %v, want a partial then a complete", disc.announced)
	}
}

// TestDownloadRetriesPastALyingPeer checks the whole point of verifying
// locally: a peer that advertises everything and serves one wrong piece costs
// time, not correctness.
func TestDownloadRetriesPastALyingPeer(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	liar := &fakePeer{addr: testEndpointAddr(t, 1, 1), has: all, corrupt: 2}
	honest := &fakePeer{addr: testEndpointAddr(t, 40, 2), has: all, corrupt: -1}
	f := newFakeFetcher(m, liar, honest)
	disc := &fakeDiscovery{peers: []netaddr.EndpointAddr{liar.addr, honest.addr}}
	c := newTestClientOn(t, newTestStore(t), disc, nil)
	c.makeFetcher = func() fetcher { return f }

	id := storeManifestOnly(t, c, m)
	dst := filepath.Join(t.TempDir(), "out")
	if err := c.Get(context.Background(), Magnet{Manifest: id}, dst, GetOptions{}); err != nil {
		t.Fatalf("Get: %v", err)
	}
	checkTree(t, dst, fixtureContent)

	f.mu.Lock()
	defer f.mu.Unlock()
	if !slices.Contains(f.requests[liar.addr.ID], 2) {
		t.Fatal("the test never asked the lying peer for the piece it lies about")
	}
	if !slices.Contains(f.requests[honest.addr.ID], 2) {
		t.Fatal("piece 2 was never re-requested from an honest peer")
	}
}

// TestDownloadConcurrencyBounds checks that the local caps on concurrent
// requests, overall and per peer, are respected.
func TestDownloadConcurrencyBounds(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	peers := []*fakePeer{
		{addr: testEndpointAddr(t, 1, 1), has: all, corrupt: -1, delay: 20 * time.Millisecond},
		{addr: testEndpointAddr(t, 40, 2), has: all, corrupt: -1, delay: 20 * time.Millisecond},
		{addr: testEndpointAddr(t, 80, 3), has: all, corrupt: -1, delay: 20 * time.Millisecond},
	}
	f := newFakeFetcher(m, peers...)
	addrs := make([]netaddr.EndpointAddr, len(peers))
	for i, p := range peers {
		addrs[i] = p.addr
	}
	policy := testPolicy()
	policy.MaxConcurrentRequests = 2
	policy.MaxRequestsPerPeer = 1
	c, err := NewClient(newTestStore(t), &fakeDiscovery{peers: addrs}, nil, policy)
	if err != nil {
		t.Fatal(err)
	}
	c.makeFetcher = func() fetcher { return f }

	id := storeManifestOnly(t, c, m)
	dst := filepath.Join(t.TempDir(), "out")
	if err := c.Get(context.Background(), Magnet{Manifest: id}, dst, GetOptions{}); err != nil {
		t.Fatalf("Get: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peak > policy.MaxConcurrentRequests {
		t.Errorf("peak concurrency = %d, limit is %d", f.peak, policy.MaxConcurrentRequests)
	}
	for id, peak := range f.perPeak {
		if peak > policy.MaxRequestsPerPeer {
			t.Errorf("peer %v peak = %d, limit is %d", id.Short(), peak, policy.MaxRequestsPerPeer)
		}
	}
}

// TestDownloadUnavailableProviders checks that unreachable peers leave the
// torrent unavailable rather than producing a truncated tree, and that the
// destination is not created.
func TestDownloadUnavailableProviders(t *testing.T) {
	m := splitFixture(t)
	dead := &fakePeer{addr: testEndpointAddr(t, 1, 1), unreachable: true, corrupt: -1}
	f := newFakeFetcher(m, dead)
	disc := &fakeDiscovery{peers: []netaddr.EndpointAddr{dead.addr}, fail: errors.New("tracker unreachable")}
	c := newTestClientOn(t, newTestStore(t), disc, nil)
	c.makeFetcher = func() fetcher { return f }

	id := storeManifestOnly(t, c, m)
	dst := filepath.Join(t.TempDir(), "out")
	err := c.Get(context.Background(), Magnet{Manifest: id}, dst, GetOptions{})
	if !errors.Is(err, ErrIncomplete) {
		t.Fatalf("Get returned %v, want an incomplete error", err)
	}
	if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("destination exists after an unavailable download: %v", err)
	}
}

// TestDownloadCancellation checks that cancelling a download returns promptly
// and leaves no goroutines behind.
func TestDownloadCancellation(t *testing.T) {
	m := splitFixture(t)
	n := m.PieceCount()
	all := make([]int, n)
	for i := range all {
		all[i] = i
	}
	slow := &fakePeer{addr: testEndpointAddr(t, 1, 1), has: all, corrupt: -1, delay: time.Hour}
	f := newFakeFetcher(m, slow)
	c := newTestClientOn(t, newTestStore(t), &fakeDiscovery{peers: []netaddr.EndpointAddr{slow.addr}}, nil)
	c.makeFetcher = func() fetcher { return f }
	id := storeManifestOnly(t, c, m)

	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- c.Get(ctx, Magnet{Manifest: id}, filepath.Join(t.TempDir(), "out"), GetOptions{})
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Get returned %v, want context.Canceled", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("Get did not return after cancellation")
	}
	// Give the workers a moment to unwind, then check for leaks.
	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > before+2 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if after := runtime.NumGoroutine(); after > before+2 {
		t.Fatalf("goroutines: %d before, %d after", before, after)
	}
}

// storeManifestOnly writes just the manifest blob, as a client that has
// resolved a magnet but downloaded nothing yet would hold.
func storeManifestOnly(t *testing.T, c *Client, m Manifest) blobs.Hash {
	t.Helper()
	data, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	id, err := c.writeBlob(context.Background(), data)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.store.SetTag(tagName(id, tagManifest, ""), blobs.RawHash(id)); err != nil {
		t.Fatal(err)
	}
	return id
}

// checkTree verifies that dst holds exactly the expected content.
func checkTree(t *testing.T, dst string, want map[string][]byte) {
	t.Helper()
	for name, body := range want {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if len(got) != len(body) {
			t.Fatalf("%s is %d bytes, want %d", name, len(got), len(body))
		}
		if string(got) != string(body) {
			t.Fatalf("%s has the wrong content", name)
		}
	}
}
