package agreementiroh

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
)

// testParams are the default parameters with the timings scaled down so a
// round takes hundreds of milliseconds instead of seconds. Under -race,
// pure-Go VRF verification is much slower, so the step budget is widened
// to avoid timing out before votes are verified.
func testParams() Params {
	p := DefaultParams()
	step := 100 * time.Millisecond
	if raceEnabled {
		step = 500 * time.Millisecond
	}
	p.LambdaProposal = step
	p.LambdaBlock = step
	p.LambdaStep = step
	return p
}

// netParams are the timings the loopback tests use. Real gossip relays a
// message over two or three hops, and a step whose timeout is shorter than
// that spends the round in the coin-flip path; 300ms is where ten nodes on
// loopback converge in one attempt per round.
func netParams() Params {
	p := DefaultParams()
	step := 300 * time.Millisecond
	if raceEnabled {
		step = time.Second
	}
	p.LambdaProposal = step
	p.LambdaBlock = step
	p.LambdaStep = step
	return p
}

// testGenesis returns a genesis giving each of n accounts the same stake.
func testGenesis(n int, unit uint64) Genesis {
	stake := make(Stake, n)
	for i := range n {
		stake[testKey(i).Public().EndpointID()] = unit
	}
	return Genesis{Name: "agreementiroh.test", Stake: stake}
}

// A cluster is a set of nodes wired to one in-memory bus.
type cluster struct {
	genesis Genesis
	params  Params
	bus     *MemoryBus
	nodes   []*Node
	stores  []*blobs.MemStore
}

// newCluster builds n nodes over a memory bus. Nodes [0, honest) run the
// protocol; the rest broadcast votes for arbitrary values.
func newCluster(t *testing.T, n, honest int, p Params) *cluster {
	t.Helper()
	c := &cluster{genesis: testGenesis(n, 100), params: p, bus: NewMemoryBus(n)}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	for i := range n {
		store, err := blobs.NewMemStore()
		if err != nil {
			t.Fatal(err)
		}
		var tp Transport = c.bus.Transport(i)
		sk := testKey(i)
		if i >= honest {
			tp = ArbitraryVotes(tp, sk)
		}
		node, err := NewNode(sk, tp, store, c.genesis, p)
		if err != nil {
			t.Fatal(err)
		}
		node.SetLogger(logger)
		c.nodes, c.stores = append(c.nodes, node), append(c.stores, store)
	}
	return c
}

// run starts every node and stops them when the test ends.
func (c *cluster) run(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, node := range c.nodes {
		go func() {
			if err := node.Run(ctx); err != nil && ctx.Err() == nil {
				t.Errorf("node %v: %v", node.ID().Short(), err)
			}
		}()
	}
}

// waitChain waits until the first honest nodes have committed rounds
// blocks. It reports false on timeout.
func (c *cluster) waitChain(ctx context.Context, honest, rounds int) bool {
	for {
		done := true
		for _, node := range c.nodes[:honest] {
			if len(node.Chain()) < rounds {
				done = false
				break
			}
		}
		if done {
			return true
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(20 * time.Millisecond):
		}
	}
}

// checkAgreement fails the test if two honest nodes hold different blocks
// at the same round.
func (c *cluster) checkAgreement(t *testing.T, honest int) {
	t.Helper()
	want := c.nodes[0].Chain()
	for _, node := range c.nodes[1:honest] {
		got := node.Chain()
		for i := range min(len(got), len(want)) {
			if got[i].Hash() != want[i].Hash() {
				t.Fatalf("round %d: node %v holds %x, node %v holds %x",
					i+1, node.ID().Short(), hashOf(got[i]), c.nodes[0].ID().Short(), hashOf(want[i]))
			}
		}
	}
}

func hashOf(b Block) string {
	h := b.Hash()
	return fmt.Sprintf("%x", h[:6])
}
