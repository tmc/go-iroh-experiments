package sigstoreiroh

import (
	"bytes"
	"context"
	"fmt"
	"sync"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/gossip"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// A Witness verifies that a checkpoint is consistent with the largest tree
// it has seen and countersigns what it accepts with a C2SP cosignature/v1
// signature. It reads tiles through a [Mirror], so a witness is a mirror
// that also signs: it proves consistency from bytes it verified itself,
// never from the log's word.
//
// A Witness is safe for concurrent use.
type Witness struct {
	cosigner *Cosigner
	mirror   *Mirror

	mu      sync.Mutex
	head    tlogiroh.Checkpoint
	headMsg []byte
	hasHead bool
}

// NewWitness returns a witness cosigning the mirror's log with cosigner.
func NewWitness(cosigner *Cosigner, mirror *Mirror) *Witness {
	return &Witness{cosigner: cosigner, mirror: mirror}
}

// Verifier returns the witness's verifier key, for a [Policy] that counts
// its cosignatures.
func (w *Witness) Verifier() note.Verifier { return w.cosigner.Verifier() }

// Head returns the latest cosigned checkpoint, if any.
func (w *Witness) Head() (tlogiroh.Checkpoint, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.head, w.hasHead
}

// Cosign verifies the signed checkpoint msg and returns it with the
// witness's timestamped cosignature appended. A tree larger than the
// witness head must prove consistency against tiles the mirror holds; an
// equal tree must match exactly, else a *[tlogiroh.EquivocationError]; a
// smaller tree is [tlogiroh.ErrRollback]. The first checkpoint is
// trust-on-first-use.
func (w *Witness) Cosign(ctx context.Context, msg []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.cosign(ctx, msg)
}

// cosign is the regeneratable core of Cosign. It runs with w.mu held.
func (w *Witness) cosign(ctx context.Context, msg []byte) ([]byte, error) {
	log := w.mirror.Log()
	n, err := note.Open(msg, note.VerifierList(log.Verifier))
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: open checkpoint: %w", err)
	}
	cp, err := ParseCheckpoint([]byte(n.Text))
	if err != nil {
		return nil, err
	}
	if cp.Origin != log.Origin {
		return nil, fmt.Errorf("%w: checkpoint names %q, witness serves %q", tlogiroh.ErrOriginMismatch, cp.Origin, log.Origin)
	}
	if w.hasHead {
		switch {
		case cp.Tree.N < w.head.Tree.N:
			return nil, fmt.Errorf("%w: got size %d, head size %d", tlogiroh.ErrRollback, cp.Tree.N, w.head.Tree.N)
		case cp.Tree.N == w.head.Tree.N:
			if cp.Tree.Hash != w.head.Tree.Hash {
				return nil, &tlogiroh.EquivocationError{Proof: tlogiroh.Equivocation{First: w.headMsg, Second: msg}}
			}
		case w.head.Tree.N > 0:
			if err := w.consistent(ctx, cp); err != nil {
				return nil, err
			}
		}
	}
	// Preserve cosignatures by keys this witness does not know; note.Sign
	// drops UnverifiedSigs otherwise.
	n.Sigs = append(n.Sigs, n.UnverifiedSigs...)
	n.UnverifiedSigs = nil
	cosigned, err := note.Sign(n, w.cosigner)
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: cosign checkpoint: %w", err)
	}
	w.head, w.headMsg, w.hasHead = cp, bytes.Clone(cosigned), true
	return cosigned, nil
}

// consistent checks a consistency proof from the witness head to cp using
// the mirror's verified tiles.
func (w *Witness) consistent(ctx context.Context, cp tlogiroh.Checkpoint) error {
	ix, err := w.mirror.Index(ctx)
	if err != nil {
		return err
	}
	if ix.Size() < cp.Tree.N {
		return fmt.Errorf("sigstoreiroh: mirror holds %d entries, checkpoint claims %d", ix.Size(), cp.Tree.N)
	}
	proof, err := tlog.ProveTree(cp.Tree.N, w.head.Tree.N, ix.HashReader(ctx, cp.Tree))
	if err != nil {
		return fmt.Errorf("sigstoreiroh: prove consistency: %w", err)
	}
	if err := tlog.CheckTree(proof, cp.Tree.N, cp.Tree.Hash, w.head.Tree.N, w.head.Tree.Hash); err != nil {
		return fmt.Errorf("sigstoreiroh: check consistency: %w", err)
	}
	return nil
}

// Run consumes announcements on the log's gossip topic, cosigns each
// checkpoint the witness accepts, and rebroadcasts the cosigned note with
// the manifest root the announcement carried. It returns when ctx is done
// or the topic closes; close the topic after canceling ctx to release the
// event stream promptly.
func (w *Witness) Run(ctx context.Context, topic *gossip.Topic) error {
	for ev, err := range topic.Events() {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err != nil || ev.Kind != gossip.Received {
			continue
		}
		var a Announcement
		if err := a.UnmarshalBinary(ev.Content); err != nil {
			continue
		}
		cosigned, err := w.Cosign(ctx, a.Note)
		if err != nil {
			continue
		}
		data, err := Announcement{Note: cosigned, Manifest: a.Manifest}.MarshalBinary()
		if err != nil {
			continue
		}
		topic.Broadcast(ctx, data)
	}
	return nil
}
