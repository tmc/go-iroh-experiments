package agreementiroh

import (
	"bytes"
	"context"
	"time"
)

// This file is BA⋆ as stated in Gilad et al., "Algorand: Scaling Byzantine
// Agreements for Cryptocurrencies" (SOSP 2017): CommitteeVote, CountVotes,
// Reduction, BinaryBA⋆ and the final-versus-tentative rule. The paper's
// receive-loop inside CountVotes is split out here: one goroutine files
// every arriving vote into the round's per-step tallies (see addVote), and
// CountVotes only waits for a tally to cross a threshold. Votes that arrive
// before their step begins therefore still count, which the literal
// algorithm loses.

// committeeVote runs committee sortition for a step and, when selected,
// gossips a vote for value. The node counts its own vote itself: gossip
// does not echo a sender's own broadcast.
func (n *Node) committeeVote(ctx context.Context, step uint64, value [32]byte) error {
	n.mu.Lock()
	round, seed := n.rs.round, n.rs.seed
	n.mu.Unlock()

	hash, proof, j, err := Sortition(n.vrfKey, seed, RoleCommittee, round, step, n.params.tau(step), n.weight, n.total)
	if err != nil {
		return err
	}
	if j == 0 {
		return nil
	}
	v := Vote{Round: round, Step: step, Value: value, Voter: n.id, VRFHash: hash, Proof: proof, J: j}
	v.Sign(n.sk)
	data, err := v.MarshalBinary()
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.addVote(v)
	n.signal()
	n.mu.Unlock()
	return n.broadcast(ctx, kindVote, data)
}

// countVotes waits for one value at step to reach threshold weighted votes.
// It reports ok=false when the timeout expires first, which is the paper's
// TIMEOUT. It returns errDecided when a peer's certificate settles the
// round while waiting.
func (n *Node) countVotes(ctx context.Context, step, threshold uint64, timeout time.Duration) (value [32]byte, ok bool, err error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	for {
		n.mu.Lock()
		if n.rs.decided != nil {
			n.mu.Unlock()
			return value, false, errDecided
		}
		if step < StepFinal && n.rs.maxAttempt > n.rs.attempt {
			n.mu.Unlock()
			return value, false, errAttempt
		}
		best, weight := leader(n.rs.tally(step))
		changed := n.changed
		n.mu.Unlock()
		if weight >= threshold {
			return best, true, nil
		}
		select {
		case <-ctx.Done():
			return value, false, ctx.Err()
		case <-timer.C:
			return value, false, nil
		case <-changed:
		}
	}
}

// leader returns the tally's heaviest value, ties broken by value, so every
// node reads the same tally the same way.
func leader(t *tally) ([32]byte, uint64) {
	var best [32]byte
	var weight uint64
	for value, w := range t.counts {
		if w > weight || (w == weight && bytes.Compare(value[:], best[:]) < 0) {
			best, weight = value, w
		}
	}
	return best, weight
}

// commonCoin returns the shared coin of a step: the low bit of the smallest
// sub-user digest any vote in that step carried. Nodes that saw the same
// votes agree on it, which is what breaks a tie in binary agreement.
func (n *Node) commonCoin(step uint64) uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	t := n.rs.tally(step)
	if !t.hasCoin {
		return 0
	}
	return uint64(t.coin[31] & 1)
}

// reduction is the paper's Algorithm 6: two committee votes that reduce
// agreement on an arbitrary block hash to agreement between one hash and
// the round's empty block.
func (n *Node) reduction(ctx context.Context, base uint64, hblock [32]byte) ([32]byte, error) {
	p := n.params
	empty := n.emptyHash()
	if err := n.committeeVote(ctx, base+StepReduction1, hblock); err != nil {
		return empty, err
	}
	first, ok, err := n.countVotes(ctx, base+StepReduction1, p.StepThreshold(), p.LambdaBlock+p.LambdaStep)
	if err != nil {
		return empty, err
	}
	if !ok {
		first = empty
	}
	if err := n.committeeVote(ctx, base+StepReduction2, first); err != nil {
		return empty, err
	}
	second, ok, err := n.countVotes(ctx, base+StepReduction2, p.StepThreshold(), p.LambdaStep)
	if err != nil {
		return empty, err
	}
	if !ok {
		return empty, nil
	}
	return second, nil
}

// binaryBA is the paper's Algorithm 7, BinaryBA⋆: at most MaxSteps steps of
// three sub-steps each, voting for the block, then for the empty block,
// then flipping the common coin. It reports ok=false when the step budget
// runs out; the caller starts a fresh attempt in a disjoint step space.
func (n *Node) binaryBA(ctx context.Context, base uint64, block [32]byte) (value [32]byte, ok bool, err error) {
	p := n.params
	empty := n.emptyHash()
	thr := p.StepThreshold()
	gstep := func(s uint64) uint64 { return base + StepBinary + s - 1 }

	r := block
	for step := uint64(1); step < uint64(p.MaxSteps); {
		// Vote for the current value; adopt the block on timeout.
		if err := n.committeeVote(ctx, gstep(step), r); err != nil {
			return value, false, err
		}
		v, got, err := n.countVotes(ctx, gstep(step), thr, p.LambdaStep)
		if err != nil {
			return value, false, err
		}
		if !got {
			r = block
		} else {
			r = v
			if r != empty {
				for s := step + 1; s <= step+3; s++ {
					if err := n.committeeVote(ctx, gstep(s), r); err != nil {
						return value, false, err
					}
				}
				if step == 1 {
					if err := n.committeeVote(ctx, StepFinal, r); err != nil {
						return value, false, err
					}
				}
				return r, true, nil
			}
		}
		step++

		// Vote again; adopt the empty block on timeout.
		if err := n.committeeVote(ctx, gstep(step), r); err != nil {
			return value, false, err
		}
		v, got, err = n.countVotes(ctx, gstep(step), thr, p.LambdaStep)
		if err != nil {
			return value, false, err
		}
		if !got {
			r = empty
		} else {
			r = v
			if r == empty {
				for s := step + 1; s <= step+3; s++ {
					if err := n.committeeVote(ctx, gstep(s), r); err != nil {
						return value, false, err
					}
				}
				return r, true, nil
			}
		}
		step++

		// Vote a third time; on timeout let the common coin decide.
		if err := n.committeeVote(ctx, gstep(step), r); err != nil {
			return value, false, err
		}
		v, got, err = n.countVotes(ctx, gstep(step), thr, p.LambdaStep)
		if err != nil {
			return value, false, err
		}
		if got {
			r = v
		} else if n.commonCoin(gstep(step)) == 0 {
			r = block
		} else {
			r = empty
		}
		step++
	}
	return value, false, nil
}

// emptyHash returns the hash of the current round's empty block.
func (n *Node) emptyHash() [32]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.rs.emptyHash
}
