package torrentiroh

import (
	"fmt"
	"slices"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// A provider is one peer's local scheduling state. Every field is local and
// non-authoritative: a bitfield is what a peer claimed, a score is what this
// process observed, and neither is recorded anywhere or shared.
type provider struct {
	addr        netaddr.EndpointAddr
	bits        Bitfield
	generation  uint64
	inflight    int
	lastSuccess time.Time
	score       int
	gone        bool // unreachable; not selected again this download
}

// usable reports whether p may be selected. A peer that has hit the score
// floor is skipped for the rest of the download: it has failed enough times
// that trying it again is more likely to waste a slot than to make progress.
func (p *provider) usable(policy Policy) bool {
	return !p.gone && p.score > policy.MinPeerScore
}

// A scheduler decides which piece to ask which peer for.
//
// It is deterministic: given the same peers, bitfields, and outcomes it makes
// the same choices, so a failure is reproducible.
type scheduler struct {
	policy   Policy
	pieces   []PieceRef
	need     []bool
	assigned []bool
	attempts []int
	inflight int

	order []key.EndpointID // peers in insertion-stable key order
	peers map[key.EndpointID]*provider

	// refused records, per piece, the peers that already failed to deliver
	// it. A peer is asked for a given piece at most once, so one bad
	// provider cannot consume a piece's whole retry budget.
	refused []map[key.EndpointID]bool
}

// newScheduler returns a scheduler for the pieces of m that have is missing.
func newScheduler(m Manifest, have Bitfield, policy Policy) *scheduler {
	refs := m.Pieces()
	s := &scheduler{
		policy:   policy.withDefaults(),
		pieces:   refs,
		need:     make([]bool, len(refs)),
		assigned: make([]bool, len(refs)),
		attempts: make([]int, len(refs)),
		refused:  make([]map[key.EndpointID]bool, len(refs)),
		peers:    make(map[key.EndpointID]*provider),
	}
	for i := range refs {
		s.need[i] = !have.Has(i)
	}
	return s
}

// remaining returns how many pieces are still missing.
func (s *scheduler) remaining() int {
	n := 0
	for _, need := range s.need {
		if need {
			n++
		}
	}
	return n
}

// done reports whether every piece is held.
func (s *scheduler) done() bool { return s.remaining() == 0 }

// observe records a peer's availability response.
//
// A response whose generation goes backwards is rejected: generation only
// increases as a peer gains pieces, so a regression is either a replay or a
// peer that cannot be reasoned about, and in both cases the older claim is the
// one already accounted for.
func (s *scheduler) observe(addr netaddr.EndpointAddr, resp HaveResponse) error {
	if resp.PieceCount != 0 && int(resp.PieceCount) != len(s.pieces) {
		return fmt.Errorf("%w: peer claims %d pieces, manifest has %d", ErrHave, resp.PieceCount, len(s.pieces))
	}
	if len(resp.Bits) != (int(resp.PieceCount)+7)/8 {
		return fmt.Errorf("%w: bitfield is %d bytes for %d pieces", ErrHave, len(resp.Bits), resp.PieceCount)
	}
	if len(s.peers) >= s.policy.MaxPeers {
		if _, known := s.peers[addr.ID]; !known {
			return nil
		}
	}
	p, ok := s.peers[addr.ID]
	if !ok {
		p = &provider{addr: addr}
		s.peers[addr.ID] = p
		s.order = append(s.order, addr.ID)
		slices.SortFunc(s.order, func(a, b key.EndpointID) int { return a.Compare(b) })
	}
	if ok && resp.Generation < p.generation {
		return fmt.Errorf("%w: generation went backwards, %d then %d", ErrHave, p.generation, resp.Generation)
	}
	p.addr = addr
	p.bits = slices.Clone(resp.Bits)
	p.generation = resp.Generation
	return nil
}

// next returns the next piece to request and the peer to request it from.
//
// The choice is rarest-first: the piece advertised by the fewest usable peers,
// breaking ties by manifest order, which is file index then piece index. Among
// the peers holding that piece it prefers the one with the fewest requests in
// flight, then the most recent successful transfer, then the lower endpoint
// key.
func (s *scheduler) next() (int, *provider, bool) {
	if s.inflight >= s.policy.MaxConcurrentRequests {
		return 0, nil, false
	}
	type candidate struct {
		piece  int
		rarity int
	}
	var candidates []candidate
	for i := range s.pieces {
		if !s.need[i] || s.assigned[i] {
			continue
		}
		rarity := 0
		for _, id := range s.order {
			if s.holds(s.peers[id], i) {
				rarity++
			}
		}
		if rarity == 0 {
			continue
		}
		candidates = append(candidates, candidate{piece: i, rarity: rarity})
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.rarity != b.rarity {
			return a.rarity - b.rarity
		}
		return a.piece - b.piece
	})
	for _, cand := range candidates {
		if p := s.pick(cand.piece); p != nil {
			s.assigned[cand.piece] = true
			s.inflight++
			p.inflight++
			return cand.piece, p, true
		}
	}
	return 0, nil, false
}

// holds reports whether p is a usable provider for piece i: it advertises the
// piece, is still selectable, and has not already failed to deliver it.
func (s *scheduler) holds(p *provider, i int) bool {
	return p.usable(s.policy) && p.bits.Has(i) && !s.refused[i][p.addr.ID]
}

// pick returns the best peer with capacity holding piece i, or nil.
func (s *scheduler) pick(i int) *provider {
	var best *provider
	for _, id := range s.order {
		p := s.peers[id]
		if !s.holds(p, i) || p.inflight >= s.policy.MaxRequestsPerPeer {
			continue
		}
		if best == nil {
			best = p
			continue
		}
		switch {
		case p.inflight != best.inflight:
			if p.inflight < best.inflight {
				best = p
			}
		case !p.lastSuccess.Equal(best.lastSuccess):
			if p.lastSuccess.After(best.lastSuccess) {
				best = p
			}
		default:
			if p.addr.ID.Compare(best.addr.ID) < 0 {
				best = p
			}
		}
	}
	return best
}

// succeed records a verified piece from p.
func (s *scheduler) succeed(piece int, p *provider, now time.Time) {
	s.release(piece, p)
	s.need[piece] = false
	p.lastSuccess = now
	if p.score < s.policy.MaxPeerScore {
		p.score++
	}
}

// fail records a piece that p did not deliver: a timeout, a missing blob,
// invalid bytes, or a broken connection. The candidate result is discarded,
// the peer's local score drops, and the piece becomes schedulable again.
//
// It reports an error only when the piece has been tried too many times, which
// is a failure of the download, not of any one peer.
func (s *scheduler) fail(piece int, p *provider, unreachable bool) error {
	s.release(piece, p)
	if s.refused[piece] == nil {
		s.refused[piece] = make(map[key.EndpointID]bool)
	}
	s.refused[piece][p.addr.ID] = true
	if p.score > s.policy.MinPeerScore {
		p.score--
	}
	if unreachable {
		p.gone = true
	}
	s.attempts[piece]++
	if s.attempts[piece] >= s.policy.MaxPieceAttempts {
		return fmt.Errorf("%w: piece %d failed %d times", ErrIncomplete, piece, s.attempts[piece])
	}
	return nil
}

func (s *scheduler) release(piece int, p *provider) {
	if s.assigned[piece] {
		s.assigned[piece] = false
		s.inflight--
	}
	if p.inflight > 0 {
		p.inflight--
	}
}

// stuck reports whether nothing is in flight and nothing can be scheduled, so
// the current peer set cannot finish the download.
func (s *scheduler) stuck() bool {
	if s.inflight > 0 || s.done() {
		return false
	}
	for i := range s.pieces {
		if !s.need[i] || s.assigned[i] {
			continue
		}
		if s.pick(i) != nil {
			return false
		}
	}
	return true
}
