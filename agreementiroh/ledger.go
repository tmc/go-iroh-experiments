package agreementiroh

import (
	"context"
	"fmt"
	"slices"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"golang.org/x/mod/sumdb/tlog"
)

// A ledger is the transparency log a committee finalizes: a tlogiroh
// operator whose checkpoints are signed by the genesis-derived log key, so
// every node produces byte-identical checkpoints for the same history.
//
// The stored hashes are mirrored here as well as inside the operator. That
// duplication buys speculation: a node must compute the checkpoint a
// proposed block claims before deciding whether to vote for it, and an
// operator cannot be rolled back.
type ledger struct {
	origin     string
	op         *tlogiroh.Operator
	hashes     []tlog.Hash
	size       int64
	checkpoint []byte // C2SP checkpoint text of the applied tree
}

func newLedger(ctx context.Context, g Genesis) (*ledger, error) {
	signer, err := LogSigner(g)
	if err != nil {
		return nil, err
	}
	op, err := tlogiroh.NewOperator(g.Origin(), signer)
	if err != nil {
		return nil, fmt.Errorf("agreementiroh: new ledger: %w", err)
	}
	l := &ledger{origin: g.Origin(), op: op}
	if _, err := op.Publish(ctx); err != nil {
		return nil, fmt.Errorf("agreementiroh: publish empty tree: %w", err)
	}
	if l.checkpoint, err = l.text(nil); err != nil {
		return nil, err
	}
	return l, nil
}

// readStored reads stored hashes out of a slice, the shape
// [tlog.HashReader] wants.
func readStored(hashes []tlog.Hash, indexes []int64) ([]tlog.Hash, error) {
	out := make([]tlog.Hash, len(indexes))
	for i, index := range indexes {
		if index < 0 || index >= int64(len(hashes)) {
			return nil, fmt.Errorf("agreementiroh: stored hash index %d out of range", index)
		}
		out[i] = hashes[index]
	}
	return out, nil
}

// tree returns the tree that appending entries would produce, without
// changing the ledger.
func (l *ledger) tree(entries [][]byte) (tlog.Tree, error) {
	hashes := slices.Clone(l.hashes)
	size := l.size
	reader := tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
		return readStored(hashes, indexes)
	})
	for _, entry := range entries {
		stored, err := tlog.StoredHashes(size, entry, reader)
		if err != nil {
			return tlog.Tree{}, fmt.Errorf("agreementiroh: speculate append: %w", err)
		}
		hashes = append(hashes, stored...)
		size++
	}
	root, err := tlog.TreeHash(size, reader)
	if err != nil {
		return tlog.Tree{}, fmt.Errorf("agreementiroh: speculate tree hash: %w", err)
	}
	return tlog.Tree{N: size, Hash: root}, nil
}

// text returns the checkpoint text that appending entries would produce.
func (l *ledger) text(entries [][]byte) ([]byte, error) {
	tree, err := l.tree(entries)
	if err != nil {
		return nil, err
	}
	return tlogiroh.Checkpoint{Origin: l.origin, Tree: tree}.MarshalText()
}

// apply appends entries and publishes the resulting checkpoint. It reports
// an error if the published checkpoint is not want, which means the block
// that carried want was not built from this history.
func (l *ledger) apply(ctx context.Context, entries [][]byte, want []byte) error {
	text, err := l.text(entries)
	if err != nil {
		return err
	}
	if string(text) != string(want) {
		return fmt.Errorf("agreementiroh: block checkpoint %q, ledger computes %q", want, text)
	}
	// Compute the mirror's hashes before touching the operator, so a
	// failure cannot leave the two at different sizes.
	for _, entry := range entries {
		stored, err := tlog.StoredHashes(l.size, entry, tlog.HashReaderFunc(func(indexes []int64) ([]tlog.Hash, error) {
			return readStored(l.hashes, indexes)
		}))
		if err != nil {
			return fmt.Errorf("agreementiroh: append entry: %w", err)
		}
		if _, err := l.op.Append(ctx, entry); err != nil {
			return fmt.Errorf("agreementiroh: append entry: %w", err)
		}
		l.hashes = append(l.hashes, stored...)
		l.size++
	}
	if _, err := l.op.Publish(ctx); err != nil {
		return fmt.Errorf("agreementiroh: publish: %w", err)
	}
	l.checkpoint = text
	return nil
}
