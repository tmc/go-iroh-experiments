package agreementiroh

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
	"lukechampine.com/blake3"
)

// A Genesis fixes a log: its name and the stake table that decides every
// sortition in it. There are no stake transfers, so the table never
// changes and the genesis hash names the log.
type Genesis struct {
	Name  string `json:"name"`
	Stake Stake  `json:"stake"`
}

// Hash returns the genesis hash, over the name and the stake table in
// account order.
func (g Genesis) Hash() [32]byte {
	ids := slices.SortedFunc(maps.Keys(g.Stake), func(a, b key.EndpointID) int { return a.Compare(b) })
	h := blake3.New(32, nil)
	h.Write([]byte("agreementiroh/v1/genesis\n"))
	h.Write([]byte(g.Name))
	h.Write([]byte{'\n'})
	for _, id := range ids {
		b := id.Bytes()
		h.Write(b[:])
		var w [8]byte
		binary.BigEndian.PutUint64(w[:], g.Stake[id])
		h.Write(w[:])
	}
	return [32]byte(h.Sum(nil))
}

// Seed returns the seed of round one.
func (g Genesis) Seed() [32]byte {
	return derive("agreementiroh/v1/seed0", g.Hash(), 1)
}

// Origin returns the checkpoint origin of the log the committee finalizes.
func (g Genesis) Origin() string {
	h := g.Hash()
	return "agreementiroh/" + hex.EncodeToString(h[:])
}

// Total returns the total stake.
func (g Genesis) Total() uint64 { return g.Stake.Total() }

// Check reports whether the genesis is usable.
func (g Genesis) Check() error {
	if g.Name == "" {
		return errors.New("agreementiroh: empty genesis name")
	}
	if len(g.Stake) == 0 || g.Total() == 0 {
		return errors.New("agreementiroh: genesis has no stake")
	}
	for id, w := range g.Stake {
		if w == 0 {
			return fmt.Errorf("agreementiroh: account %v has zero stake", id.Short())
		}
	}
	return nil
}

// A Block is one round's decision: the entries the log appends and the
// checkpoint that covers them. There is no operator signature; a block's
// authority is the Certificate of final votes for its hash.
//
// Seed is the seed of the next round, drawn by the proposer with SeedProof
// over the current seed. An empty block carries the fallback seed and a
// zero proof.
type Block struct {
	Round      uint64
	Prev       [32]byte // hash of the previous block
	Seed       [32]byte // seed for round Round+1
	SeedProof  vrf.Proof
	Proposer   key.EndpointID
	Entries    []blobs.Hash
	Checkpoint []byte // C2SP checkpoint text after appending Entries
}

// Hash returns the block hash, over its full encoding.
func (b Block) Hash() [32]byte {
	data, _ := b.MarshalBinary() // encoding a block cannot fail
	h := blake3.New(32, nil)
	h.Write([]byte("agreementiroh/v1/block\n"))
	h.Write(data)
	return [32]byte(h.Sum(nil))
}

// MarshalBinary encodes the block. It never fails, so [Block.Hash] can
// ignore its error.
func (b Block) MarshalBinary() ([]byte, error) {
	var buf []byte
	buf = appendU64(buf, b.Round)
	buf = append(buf, b.Prev[:]...)
	buf = append(buf, b.Seed[:]...)
	buf = append(buf, b.SeedProof[:]...)
	id := b.Proposer.Bytes()
	buf = append(buf, id[:]...)
	buf = appendU64(buf, uint64(len(b.Entries)))
	for _, e := range b.Entries {
		buf = append(buf, e[:]...)
	}
	return appendBytes(buf, b.Checkpoint), nil
}

// UnmarshalBinary decodes a block encoded by MarshalBinary.
func (b *Block) UnmarshalBinary(data []byte) error {
	var (
		f   []byte
		n   uint64
		err error
	)
	if b.Round, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: block round: %w", err)
	}
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: block prev: %w", err)
	}
	b.Prev = [32]byte(f)
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: block seed: %w", err)
	}
	b.Seed = [32]byte(f)
	if f, data, err = readFixed(data, vrf.ProofSize); err != nil {
		return fmt.Errorf("agreementiroh: block seed proof: %w", err)
	}
	b.SeedProof = vrf.Proof(f)
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: block proposer: %w", err)
	}
	b.Proposer = key.UncheckedEndpointID([32]byte(f))
	if n, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: block entry count: %w", err)
	}
	if n > MaxBlockEntries {
		return fmt.Errorf("agreementiroh: block claims %d entries, the limit is %d", n, MaxBlockEntries)
	}
	b.Entries = make([]blobs.Hash, n)
	for i := range b.Entries {
		if f, data, err = readFixed(data, 32); err != nil {
			return fmt.Errorf("agreementiroh: block entry %d: %w", i, err)
		}
		b.Entries[i] = blobs.Hash(f)
	}
	if b.Checkpoint, data, err = readBytes(data); err != nil {
		return fmt.Errorf("agreementiroh: block checkpoint: %w", err)
	}
	if len(data) != 0 {
		return fmt.Errorf("agreementiroh: block has %d trailing bytes", len(data))
	}
	return nil
}

// Tree returns the tree the block's checkpoint describes.
func (b Block) Tree() (tlogiroh.Checkpoint, error) {
	return tlogiroh.ParseCheckpoint(b.Checkpoint)
}

// EmptyBlock returns the round's empty block, the value every node falls
// back to. It commits no entries, leaves the tree at the previous
// checkpoint, and takes the fallback seed, so every node computes the same
// bytes for it.
func EmptyBlock(round uint64, prev, seed [32]byte, checkpoint []byte) Block {
	return Block{
		Round:      round,
		Prev:       prev,
		Seed:       derive("agreementiroh/v1/seed", seed, round+1),
		Checkpoint: checkpoint,
	}
}

// derive is the fallback seed hash H(label || seed || round).
func derive(label string, seed [32]byte, round uint64) [32]byte {
	h := blake3.New(32, nil)
	h.Write([]byte(label))
	h.Write([]byte{'\n'})
	h.Write(seed[:])
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], round)
	h.Write(b[:])
	return [32]byte(h.Sum(nil))
}

// seedInput is the VRF message a proposer draws the next round's seed over.
func seedInput(seed [32]byte, round uint64) []byte {
	b := append([]byte("agreementiroh/v1/nextseed\n"), seed[:]...)
	return appendU64(b, round+1)
}

// sortEntries orders entry hashes as a block commits them.
func sortEntries(h []blobs.Hash) {
	slices.SortFunc(h, func(a, b blobs.Hash) int { return bytes.Compare(a[:], b[:]) })
}
