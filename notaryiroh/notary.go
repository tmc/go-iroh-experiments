package notaryiroh

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

// A Scanner decides whether submitted bytes may be notarized. It is the
// seam where real analysis would go; this package ships only
// [BlobScanner]. Scan returns the reason for its decision, which the
// verdict records either way.
type Scanner interface {
	Scan(ctx context.Context, sub Submission, data []byte) (allow bool, reason string)
}

// A BlobScanner is the built-in Scanner. It rejects blobs larger than
// MaxSize, blobs whose recomputed identity does not match the submission,
// and blobs whose SHA-256 is in Deny. Standing in for malware analysis, the
// denylist is this experiment's XProtect definition file.
type BlobScanner struct {
	MaxSize int64
	Deny    map[[32]byte]bool
}

// DefaultMaxSize is the size limit a BlobScanner uses when MaxSize is zero.
const DefaultMaxSize = 64 << 20

// Scan implements [Scanner].
func (s BlobScanner) Scan(ctx context.Context, sub Submission, data []byte) (bool, string) {
	max := s.MaxSize
	if max == 0 {
		max = DefaultMaxSize
	}
	if int64(len(data)) > max {
		return false, fmt.Sprintf("blob is %d bytes, limit is %d", len(data), max)
	}
	if s.Deny[sha256.Sum256(data)] {
		return false, "blob is on the denylist"
	}
	id, err := ReadIdentity(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return false, "cannot read identity: " + err.Error()
	}
	if id != sub.Identity {
		return false, fmt.Sprintf("blob is %s, submission claims %s", id, sub.Identity)
	}
	return true, "scanned"
}

// ReadDenylist reads a denylist: one hex SHA-256 per line, with blank lines
// and lines starting with # ignored.
func ReadDenylist(r io.Reader) (map[[32]byte]bool, error) {
	deny := make(map[[32]byte]bool)
	scanner := bufio.NewScanner(r)
	for line := 1; scanner.Scan(); line++ {
		text := strings.TrimSpace(scanner.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var h [32]byte
		if _, err := hex.Decode(h[:], []byte(text)); err != nil || len(text) != 2*len(h) {
			return nil, fmt.Errorf("notaryiroh: denylist line %d: not a hex sha256", line)
		}
		deny[h] = true
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("notaryiroh: read denylist: %w", err)
	}
	return deny, nil
}

// OpenDenylist reads the denylist file at name. A missing file is an empty
// denylist.
func OpenDenylist(name string) (map[[32]byte]bool, error) {
	f, err := os.Open(name)
	if errors.Is(err, os.ErrNotExist) {
		return map[[32]byte]bool{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return ReadDenylist(f)
}

// A Notary is one of the N independent parties whose allow verdicts a
// ticket needs K of. It replaces "Apple said yes" with "K independent
// parties said yes, in an append-only log anyone can audit".
//
// Key signs verdicts and revocations, Scanner decides them, and Fetch
// retrieves the submitted bytes from the iroh blobs ticket a submission was
// announced with; see [EndpointFetcher].
type Notary struct {
	Key     key.SecretKey
	Scanner Scanner
	Fetch   func(ctx context.Context, t blobs.Ticket) ([]byte, error)
}

// EndpointFetcher returns a fetcher that dials the ticket's provider with
// ep and reads the blob it names.
func EndpointFetcher(ep *iroh.Endpoint) func(context.Context, blobs.Ticket) ([]byte, error) {
	return func(ctx context.Context, t blobs.Ticket) ([]byte, error) {
		return tlogiroh.DialBlobGetter(ep, t.Addr())(ctx, t.Hash())
	}
}

// Public returns the notary's public key, the value a [Policy] lists.
func (n *Notary) Public() key.PublicKey { return n.Key.Public() }

// Review fetches the bytes sub names, scans them, and returns a signed
// verdict. A submission whose bytes cannot be fetched is denied: a notary
// vouches only for what it has seen.
func (n *Notary) Review(ctx context.Context, sub Submission, blob string) (Verdict, error) {
	allow, reason := false, "no blob offered"
	if t, err := blobs.ParseTicket(blob); blob == "" {
		// keep the default reason
	} else if err != nil {
		reason = "bad blob ticket: " + err.Error()
	} else if t.Hash().Bytes() != sub.Blob {
		reason = "blob ticket does not name the submitted blob"
	} else if data, err := n.Fetch(ctx, t); err != nil {
		reason = "cannot fetch blob: " + err.Error()
	} else {
		allow, reason = n.Scanner.Scan(ctx, sub, data)
	}
	return NewVerdict(sub.Identity.CDHash, allow, reason, n.Key)
}

// Run reviews every submission announced on topic and broadcasts its
// verdict there, where the log operator appends it. Run returns when ctx is
// done or the topic closes.
func (n *Notary) Run(ctx context.Context, topic *gossip.Topic) error {
	for a := range Records(ctx, topic) {
		if a.Record.Submission == nil {
			continue
		}
		v, err := n.Review(ctx, *a.Record.Submission, a.Blob)
		if err != nil {
			return err
		}
		if err := Announce(ctx, topic, Record{Verdict: &v}, ""); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("notaryiroh: announce verdict: %w", err)
		}
	}
	return ctx.Err()
}

// Revoke signs a revocation for cdhash and floods it on the revocation
// topic, where assessors hear it directly and the log operator appends it.
func (n *Notary) Revoke(ctx context.Context, topic *gossip.Topic, cdhash [32]byte, reason string) (Revocation, error) {
	r, err := NewRevocation(cdhash, reason, n.Key)
	if err != nil {
		return Revocation{}, err
	}
	if err := Announce(ctx, topic, Record{Revocation: &r}, ""); err != nil {
		return Revocation{}, fmt.Errorf("notaryiroh: announce revocation: %w", err)
	}
	return r, nil
}

// An Operator runs the ecosystem's log. It appends every valid record it
// hears on the submission and revocation topics and publishes a checkpoint
// after each append.
//
// The operator only appends. It cannot make a submission trusted: trust
// comes from the notary signatures inside the entries, which every assessor
// re-verifies.
type Operator struct {
	Log *tlogiroh.Operator
}

// Append verifies rec, appends it to the log, publishes a new checkpoint,
// and announces it on the checkpoint topic.
func (o *Operator) Append(ctx context.Context, rec Record, checkpoints *gossip.Topic) (int64, error) {
	if err := rec.Verify(); err != nil {
		return 0, err
	}
	data, err := rec.MarshalBinary()
	if err != nil {
		return 0, err
	}
	index, err := o.Log.Append(ctx, data)
	if err != nil {
		return 0, err
	}
	if _, err := o.Log.Publish(ctx); err != nil {
		return 0, err
	}
	if checkpoints != nil {
		if err := o.Log.Announce(ctx, checkpoints); err != nil {
			return 0, err
		}
	}
	return index, nil
}

// Run appends the records announced on submit and revoke in arrival order,
// announcing a new checkpoint after each. It returns when ctx is done or
// both topics close.
func (o *Operator) Run(ctx context.Context, submit, revoke, checkpoints *gossip.Topic) error {
	records := merge(ctx, Records(ctx, submit), Records(ctx, revoke))
	for a := range records {
		if _, err := o.Append(ctx, a.Record, checkpoints); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	return ctx.Err()
}

// merge forwards two announcement channels into one, closing it when both
// inputs are drained or ctx is done.
func merge(ctx context.Context, a, b <-chan Announced) <-chan Announced {
	out := make(chan Announced)
	go func() {
		defer close(out)
		for a != nil || b != nil {
			var v Announced
			var ok bool
			select {
			case <-ctx.Done():
				return
			case v, ok = <-a:
				if !ok {
					a = nil
					continue
				}
			case v, ok = <-b:
				if !ok {
					b = nil
					continue
				}
			}
			select {
			case out <- v:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}
