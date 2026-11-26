package torrentiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// discoveryRounds bounds how many times one download re-asks discovery for
// peers. A round ends when nothing more can be scheduled from the peers
// already known, which is when a fresh look is worth anything.
const discoveryRounds = 3

// A fetcher performs the two network operations a download needs. It is an
// interface so the scheduling and verification logic can be driven without a
// network.
type fetcher interface {
	// have asks addr for its availability bitfield.
	have(ctx context.Context, addr netaddr.EndpointAddr, manifest blobs.Hash, pieces int) (HaveResponse, error)
	// blob fetches one complete raw blob, verified against hash, refusing
	// to buffer more than maxLen bytes.
	blob(ctx context.Context, addr netaddr.EndpointAddr, hash blobs.Hash, maxLen uint64) ([]byte, error)
	// close releases every connection the fetcher opened.
	close()
}

// errUnreachable marks a peer that could not be connected to at all, as
// opposed to one that answered badly. An unreachable peer is dropped for the
// rest of the download; a peer that answers badly only loses score.
var errUnreachable = errors.New("torrentiroh: peer unreachable")

// errBadPiece marks bytes that did not match the manifest. It is the peer's
// fault, not the download's, so it costs the peer score and the piece is
// scheduled somewhere else.
var errBadPiece = errors.New("torrentiroh: piece does not match the manifest")

// dialFetcher is the fetcher backed by a [Dialer]. It keeps one connection per
// peer and ALPN for the life of a download and drops a connection that fails,
// so a retry redials rather than reusing a broken path.
type dialFetcher struct {
	dial Dialer

	mu    sync.Mutex
	conns map[connKey]Conn
}

type connKey struct {
	id   key.EndpointID
	alpn string
}

func newDialFetcher(dial Dialer) *dialFetcher {
	return &dialFetcher{dial: dial, conns: make(map[connKey]Conn)}
}

func (f *dialFetcher) conn(ctx context.Context, addr netaddr.EndpointAddr, alpn string) (Conn, error) {
	k := connKey{id: addr.ID, alpn: alpn}
	f.mu.Lock()
	if c, ok := f.conns[k]; ok {
		f.mu.Unlock()
		return c, nil
	}
	f.mu.Unlock()
	if f.dial == nil {
		return nil, errors.New("torrentiroh: client has no dialer")
	}
	c, err := f.dial.Dial(ctx, addr, alpn)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errUnreachable, err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if existing, ok := f.conns[k]; ok {
		c.Close()
		return existing, nil
	}
	f.conns[k] = c
	return c, nil
}

func (f *dialFetcher) drop(addr netaddr.EndpointAddr, alpn string) {
	k := connKey{id: addr.ID, alpn: alpn}
	f.mu.Lock()
	c, ok := f.conns[k]
	delete(f.conns, k)
	f.mu.Unlock()
	if ok {
		c.Close()
	}
}

func (f *dialFetcher) close() {
	f.mu.Lock()
	conns := f.conns
	f.conns = make(map[connKey]Conn)
	f.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (f *dialFetcher) have(ctx context.Context, addr netaddr.EndpointAddr, manifest blobs.Hash, pieces int) (HaveResponse, error) {
	c, err := f.conn(ctx, addr, ALPN)
	if err != nil {
		return HaveResponse{}, err
	}
	s, err := c.OpenStream(ctx)
	if err != nil {
		f.drop(addr, ALPN)
		return HaveResponse{}, err
	}
	defer s.Close()
	// A bad answer is a stream-level failure. QUIC streams are independent,
	// so the connection is kept: tearing it down would also kill the other
	// requests in flight to this peer, which is how one bad piece used to
	// fail a whole download.
	return RequestHave(ctx, s, manifest, pieces)
}

func (f *dialFetcher) blob(ctx context.Context, addr netaddr.EndpointAddr, hash blobs.Hash, maxLen uint64) ([]byte, error) {
	c, err := f.conn(ctx, addr, blobs.ALPN)
	if err != nil {
		return nil, err
	}
	s, err := c.OpenStream(ctx)
	if err != nil {
		f.drop(addr, blobs.ALPN)
		return nil, err
	}
	defer s.Close()
	var buf bytes.Buffer
	buf.Grow(int(min(maxLen, MaxPieceSize)))
	// maxLen comes from the already validated manifest, so a peer cannot
	// make this allocate more than one piece before the hash check.
	//
	// A blob that does not verify fails this stream only. The connection is
	// kept, because the other piece requests in flight to this peer are
	// unrelated to the one that went wrong.
	if err := blobs.DownloadBlob(ctx, s, hash, &limitWriter{w: &buf, left: int64(maxLen)}); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// limitWriter fails rather than growing past a limit, so a peer that claims a
// larger blob than the manifest declares cannot exhaust memory before the
// hash check would have caught it.
type limitWriter struct {
	w    io.Writer
	left int64
}

func (w *limitWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > w.left {
		return 0, errors.New("torrentiroh: piece longer than the manifest declares")
	}
	n, err := w.w.Write(p)
	w.left -= int64(n)
	return n, err
}

// GetOptions controls one download.
type GetOptions struct {
	// SeedFor retains the completed torrent for this long after the
	// download finishes. Zero retains nothing beyond the download.
	SeedFor time.Duration

	// Trackers are additional untrusted hints, normally the ones a magnet
	// carried. They are added to the configured discovery, never replace
	// it.
	Trackers []netaddr.EndpointAddr
}

// Get downloads the torrent named by magnet and materializes it at dst.
//
// dst must not exist: the tree is assembled in a sibling staging directory and
// renamed into place only after every piece, every complete file hash, and the
// collection root verify. A failed download leaves dst absent.
//
// Get never treats a tracker, a peer, or the manifest's own names as
// authority. Bytes reach dst only after their piece hash, their file hash, and
// the collection root all agree with the manifest the magnet named.
func (c *Client) Get(ctx context.Context, magnet Magnet, dst string, opts GetOptions) error {
	if adder, ok := c.discovery.(TrackerAdder); ok && len(opts.Trackers) > 0 {
		adder.AddTrackers(opts.Trackers...)
	}
	if len(magnet.Trackers) > 0 {
		if adder, ok := c.discovery.(TrackerAdder); ok {
			adder.AddTrackers(magnet.Trackers...)
		}
	}
	m, err := c.resolveManifest(ctx, magnet.Manifest)
	if err != nil {
		return err
	}
	if m.TotalSize > c.policy.MaxTotalSize {
		return fmt.Errorf("torrentiroh: torrent is %d bytes, local limit is %d", m.TotalSize, c.policy.MaxTotalSize)
	}
	t, err := c.register(ctx, m)
	if err != nil {
		return err
	}
	// An active pin protects the manifest and every piece for the life of
	// the download, including across a restart that resumes it.
	if err := c.Pin(magnet.Manifest, PinActive, time.Time{}); err != nil {
		return err
	}
	if err := c.tagContent(ctx, magnet.Manifest, m); err != nil {
		return err
	}
	if err := c.run(ctx, magnet.Manifest, t); err != nil {
		return err
	}
	if err := c.materialize(ctx, magnet.Manifest, m, dst); err != nil {
		return err
	}
	if opts.SeedFor > 0 {
		if err := c.Pin(magnet.Manifest, PinUntil, time.Now().Add(opts.SeedFor)); err != nil {
			return err
		}
	}
	if err := c.Unpin(magnet.Manifest, PinActive); err != nil {
		return err
	}
	if c.discovery != nil {
		if err := c.discovery.Announce(ctx, magnet.Manifest, true); err != nil {
			return err
		}
	}
	return nil
}

// Inspect returns the manifest a magnet names, fetching it from a peer when
// it is not already local.
//
// Inspect fetches no file piece and writes nothing to the destination
// filesystem, so a magnet from anywhere can be examined before any decision to
// download it. The manifest is requested by hash, so what comes back is either
// the manifest that magnet names or an error.
func (c *Client) Inspect(ctx context.Context, magnet Magnet) (Manifest, error) {
	if adder, ok := c.discovery.(TrackerAdder); ok && len(magnet.Trackers) > 0 {
		adder.AddTrackers(magnet.Trackers...)
	}
	return c.resolveManifest(ctx, magnet.Manifest)
}

// resolveManifest returns the manifest for id, from the local store when it is
// already there and otherwise from a discovered peer. The manifest blob is
// requested by hash, so a peer cannot substitute another one.
func (c *Client) resolveManifest(ctx context.Context, id blobs.Hash) (Manifest, error) {
	if data, err := blobs.ReadBlob(ctx, c.store, id); err == nil {
		if m, err := ParseManifest(data); err == nil {
			return m, nil
		}
	}
	if c.discovery == nil {
		return Manifest{}, fmt.Errorf("%w: manifest %v is not local and there is no discovery", ErrIncomplete, id.Short())
	}
	f := c.newFetch()
	defer f.close()
	var errs []error
	for addr, err := range c.discovery.Find(ctx, id, true) {
		if err != nil {
			errs = append(errs, err)
			continue
		}
		data, err := f.blob(ctx, addr, id, MaxManifestBytes)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		m, err := ParseManifest(data)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := c.writeBlob(ctx, data); err != nil {
			return Manifest{}, err
		}
		if err := c.store.SetTag(tagName(id, tagManifest, ""), blobs.RawHash(id)); err != nil {
			return Manifest{}, err
		}
		return m, nil
	}
	return Manifest{}, fmt.Errorf("%w: no provider served manifest %v: %w", ErrIncomplete, id.Short(), errors.Join(errs...))
}

// newFetch returns a fetcher for one operation.
func (c *Client) newFetch() fetcher {
	if c.makeFetcher != nil {
		return c.makeFetcher()
	}
	return newDialFetcher(c.dial)
}

// A pieceResult is one completed piece request.
type pieceResult struct {
	piece       int
	provider    *provider
	data        []byte
	err         error
	unreachable bool
}

// run downloads every missing piece of t, verifying and committing each one as
// it arrives so the client can seed it immediately.
func (c *Client) run(ctx context.Context, id blobs.Hash, t *torrent) error {
	c.mu.Lock()
	bits := append(Bitfield(nil), t.bits...)
	c.mu.Unlock()
	sch := newScheduler(t.manifest, bits, c.policy)
	if sch.done() {
		return nil
	}
	if c.discovery == nil {
		return fmt.Errorf("%w: client has no discovery", ErrIncomplete)
	}
	f := c.newFetch()
	defer f.close()

	ctx, cancel := context.WithCancel(ctx)
	results := make(chan pieceResult, c.policy.MaxConcurrentRequests)
	// The waiter is deferred first so it runs last: cancel stops the workers,
	// then the wait collects them, so run never returns with a request still
	// in flight against a store that is about to be closed.
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()

	refs := t.manifest.Pieces()
	announcedPartial := false
	for round := range discoveryRounds {
		if sch.done() {
			break
		}
		if round > 0 && !sch.stuck() {
			break
		}
		c.probe(ctx, id, sch, f, len(refs))
		for !sch.done() {
			for {
				piece, p, ok := sch.next()
				if !ok {
					break
				}
				wg.Add(1)
				go func(piece int, p *provider, ref PieceRef) {
					defer wg.Done()
					reqCtx, reqCancel := context.WithTimeout(ctx, c.policy.RequestTimeout)
					defer reqCancel()
					data, err := f.blob(reqCtx, p.addr, ref.Hash, ref.Length)
					results <- pieceResult{
						piece:       piece,
						provider:    p,
						data:        data,
						err:         err,
						unreachable: errors.Is(err, errUnreachable),
					}
				}(piece, p, refs[piece])
			}
			if sch.inflight == 0 {
				break
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case r := <-results:
				if r.err != nil {
					if err := sch.fail(r.piece, r.provider, r.unreachable); err != nil {
						return err
					}
					continue
				}
				if err := c.commitPiece(ctx, id, t, r.piece, refs[r.piece], r.data); err != nil {
					if errors.Is(err, errBadPiece) {
						// The peer served bytes that are not the piece. The
						// candidate result is discarded and never reaches
						// the destination; the peer loses score.
						if err := sch.fail(r.piece, r.provider, false); err != nil {
							return err
						}
						continue
					}
					// A local storage failure is not the peer's fault and
					// cannot be routed around, so it fails the download.
					return err
				}
				sch.succeed(r.piece, r.provider, time.Now())
				if !announcedPartial {
					announcedPartial = true
					_ = c.discovery.Announce(ctx, id, false)
				}
			}
		}
	}
	if !sch.done() {
		return fmt.Errorf("%w: %d of %d pieces unavailable", ErrIncomplete, sch.remaining(), len(refs))
	}
	return nil
}

// probe asks discovery for providers and each provider for its bitfield.
// A provider that fails to answer is simply not usable this round; it does not
// fail the download and does not suppress the others.
func (c *Client) probe(ctx context.Context, id blobs.Hash, sch *scheduler, f fetcher, pieces int) {
	type answer struct {
		addr netaddr.EndpointAddr
		resp HaveResponse
		err  error
	}
	var addrs []netaddr.EndpointAddr
	for addr, err := range c.discovery.Find(ctx, id, true) {
		if err != nil {
			continue
		}
		addrs = append(addrs, addr)
		if len(addrs) >= c.policy.MaxPeers {
			break
		}
	}
	answers := make([]answer, len(addrs))
	var wg sync.WaitGroup
	for i, addr := range addrs {
		wg.Add(1)
		go func(i int, addr netaddr.EndpointAddr) {
			defer wg.Done()
			probeCtx, cancel := context.WithTimeout(ctx, c.policy.RequestTimeout)
			defer cancel()
			resp, err := f.have(probeCtx, addr, id, pieces)
			answers[i] = answer{addr: addr, resp: resp, err: err}
		}(i, addr)
	}
	wg.Wait()
	for _, a := range answers {
		if a.err != nil {
			continue
		}
		_ = sch.observe(a.addr, a.resp)
	}
}

// commitPiece stores one verified piece, names it with a tag, and publishes it
// locally so this client can seed it before the download finishes.
func (c *Client) commitPiece(ctx context.Context, id blobs.Hash, t *torrent, index int, ref PieceRef, data []byte) error {
	// The bytes are checked against the manifest before they are stored, so
	// an unverified byte never enters the store, let alone the destination.
	if uint64(len(data)) != ref.Length {
		return fmt.Errorf("%w: piece %d is %d bytes, manifest says %d", errBadPiece, index, len(data), ref.Length)
	}
	if got := blobs.NewHash(data); got != ref.Hash {
		return fmt.Errorf("%w: piece %d hashes to %v, manifest says %v", errBadPiece, index, got.Short(), ref.Hash.Short())
	}
	hash, err := c.writeBlob(ctx, data)
	if err != nil {
		return err
	}
	if hash != ref.Hash {
		return fmt.Errorf("torrentiroh: piece %d stored as %v, manifest says %v", index, hash.Short(), ref.Hash.Short())
	}
	if err := c.tagPiece(id, index, hash); err != nil {
		return err
	}
	c.mu.Lock()
	t.bits.Set(index)
	t.generation++
	c.mu.Unlock()
	return nil
}
