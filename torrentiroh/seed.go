package torrentiroh

import (
	"context"
	"fmt"
	"time"

	"github.com/tmc/go-iroh/blobs"
)

// SeedOptions controls one seeding session.
type SeedOptions struct {
	// Until, when non-zero, retains the torrent only until that time. The
	// pin outlives the process; stopping the seed does not release it.
	Until time.Time

	// QuotaBytes, when positive, is the total size of seed-pinned torrents
	// this store keeps. Seeds over the quota are released
	// least-recently-served first when [Client.Collect] runs.
	QuotaBytes uint64
}

// Seed serves an already verified torrent until ctx is done.
//
// Seeding announces availability and refreshes that announcement at
// [Policy.AnnounceInterval], because a tracker expires what it is not told
// about again. It announces complete only when every piece is held; a partial
// seed announces partial, which is honest and still useful, since pieces are
// ordinary blobs any peer can fetch one at a time.
//
// Seed does not serve blobs itself. Serving is the endpoint's job: register
// [blobs.ALPN] with the store and [ALPN] with a [Handler] over this client.
func (c *Client) Seed(ctx context.Context, manifest blobs.Hash, opts SeedOptions) error {
	m, ok := c.Manifest(manifest)
	if !ok {
		return fmt.Errorf("%w: torrent %v is not local", ErrIncomplete, manifest.Short())
	}
	if opts.Until.IsZero() {
		if err := c.Pin(manifest, PinSeed, time.Time{}); err != nil {
			return err
		}
	} else if err := c.Pin(manifest, PinUntil, opts.Until); err != nil {
		return err
	}
	if err := c.tagContent(ctx, manifest, m); err != nil {
		return err
	}
	if c.discovery == nil {
		return fmt.Errorf("%w: client has no discovery", ErrIncomplete)
	}
	for {
		if err := c.announceAvailability(ctx, manifest); err != nil {
			return err
		}
		// Wake at whichever comes first, the next refresh or the deadline,
		// so a short-lived seed stops when it said it would rather than at
		// the end of a refresh interval.
		wait := c.policy.AnnounceInterval()
		if !opts.Until.IsZero() {
			left := time.Until(opts.Until)
			if left <= 0 {
				return nil
			}
			wait = min(wait, left)
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
		}
	}
}

// announceAvailability tells discovery whether this endpoint holds all or only
// some of a torrent. What it holds is read from the local store, never from
// what was announced before.
func (c *Client) announceAvailability(ctx context.Context, manifest blobs.Hash) error {
	c.mu.Lock()
	t, ok := c.torrents[manifest]
	var complete bool
	if ok {
		complete = t.bits.Complete(t.manifest.PieceCount())
	}
	c.mu.Unlock()
	if !ok {
		return fmt.Errorf("%w: torrent %v is not local", ErrIncomplete, manifest.Short())
	}
	return c.discovery.Announce(ctx, manifest, complete)
}

// Announce publishes current availability once. It is the single-shot form of
// what [Client.Seed] repeats.
func (c *Client) Announce(ctx context.Context, manifest blobs.Hash) error {
	if c.discovery == nil {
		return fmt.Errorf("%w: client has no discovery", ErrIncomplete)
	}
	return c.announceAvailability(ctx, manifest)
}
