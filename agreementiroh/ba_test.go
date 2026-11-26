package agreementiroh

import (
	"context"
	"testing"
	"time"
)

// TestAgreementHonest runs the state machine over the in-memory bus with
// every node honest: all of them must finalize the same chain.
func TestAgreementHonest(t *testing.T) {
	const nodes, rounds = 10, 4
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c := newCluster(t, nodes, nodes, testParams())
	c.run(t, ctx)
	if !c.waitChain(ctx, nodes, rounds) {
		t.Fatal("nodes did not reach the round count")
	}
	c.checkAgreement(t, nodes)

	block, cert, ok := c.nodes[0].Head()
	if !ok {
		t.Fatal("no final block")
	}
	if err := VerifyCertificate(c.genesis.Stake, c.params, cert, block.Hash()); err != nil {
		t.Fatalf("head certificate: %v", err)
	}
}

// TestAgreementByzantineMinority holds three of ten accounts, 30% of the
// stake, and votes arbitrarily with them. Safety must hold: no two honest
// nodes may commit different blocks in a round. Liveness must hold too,
// though rounds may end tentative: with 70% honest stake and a 0.74 final
// threshold, the final step often falls short, which is the paper's own
// prediction and not a defect.
func TestAgreementByzantineMinority(t *testing.T) {
	const nodes, honest, rounds = 10, 7, 3
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	p := testParams()
	// A twenty-member committee is too small to separate 70% honest stake
	// from a 68.5% threshold; widen it so the test measures the protocol
	// rather than the variance of a small sample.
	p.TauStep, p.TauFinal = 200, 200

	c := newCluster(t, nodes, honest, p)
	c.run(t, ctx)
	if !c.waitChain(ctx, honest, rounds) {
		c.checkAgreement(t, honest)
		t.Fatal("honest nodes did not reach the round count")
	}
	c.checkAgreement(t, honest)
}

// TestAgreementByzantineMajorityStalls documents the boundary: with 40% of
// the stake voting arbitrarily no step can reach a 68.5% threshold, so
// liveness is lost. Safety is not: the honest nodes still agree on every
// round they did commit.
func TestAgreementByzantineMajorityStalls(t *testing.T) {
	const nodes, honest = 10, 6
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	p := testParams()
	p.TauStep, p.TauFinal = 200, 200

	c := newCluster(t, nodes, honest, p)
	c.run(t, ctx)

	// The all-honest cluster commits several rounds a second. Give this one
	// far longer and see how little it manages.
	deadline, cancelWait := context.WithTimeout(ctx, 10*time.Second)
	defer cancelWait()
	if c.waitChain(deadline, honest, 4) {
		t.Fatal("40% adversarial stake did not cost liveness")
	}
	c.checkAgreement(t, honest)
	for _, node := range c.nodes[:honest] {
		_, _, final := node.Head()
		t.Logf("node %v: %d blocks in 10s, final head %v", node.ID().Short(), len(node.Chain()), final)
	}
}
