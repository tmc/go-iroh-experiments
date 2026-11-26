package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/agreementiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
)

func runSim(args []string) error {
	fs := newFlagSet("sim")
	count := fs.Int("nodes", 10, "number of accounts")
	rounds := fs.Int("rounds", 20, "rounds to run")
	stake := fs.Uint64("stake", 100, "stake units per account")
	byzantine := fs.Float64("byzantine", 0, "fraction of stake that votes arbitrarily")
	partition := fs.String("partition", "", `split the committee in half, "3s@r5"`)
	lambda := fs.Duration("lambda", 100*time.Millisecond, "step timeout")
	tau := fs.Uint64("tau", 0, "committee size (default: the package default)")
	fs.Parse(args)

	if *count < 1 {
		return fmt.Errorf("-nodes must be positive")
	}
	hold, at, err := parsePartition(*partition)
	if err != nil {
		return err
	}
	honest := *count - int(float64(*count)**byzantine+0.5)
	if honest < 1 {
		return fmt.Errorf("-byzantine %g leaves no honest account", *byzantine)
	}

	p := agreementiroh.DefaultParams()
	p.LambdaProposal, p.LambdaBlock, p.LambdaStep = *lambda, *lambda, *lambda
	if *tau > 0 {
		p.TauStep, p.TauFinal = *tau, *tau
	}

	keys := make([]key.SecretKey, *count)
	table := make(agreementiroh.Stake, *count)
	for i := range keys {
		var seed [32]byte
		seed[0] = byte(i + 1)
		copy(seed[1:], "agreementiroh sim account")
		keys[i] = key.NewSecretKey(seed)
		table[keys[i].Public().EndpointID()] = *stake
	}
	g := agreementiroh.Genesis{Name: "agreementiroh/sim", Stake: table}
	if err := g.Check(); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	bus := agreementiroh.NewMemoryBus(*count)
	nodes := make([]*agreementiroh.Node, *count)
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	for i := range keys {
		store, err := blobs.NewMemStore()
		if err != nil {
			return err
		}
		tp := bus.Transport(i)
		if i >= honest {
			tp = agreementiroh.ArbitraryVotes(tp, keys[i])
		}
		node, err := agreementiroh.NewNode(keys[i], tp, store, g, p)
		if err != nil {
			return err
		}
		node.SetLogger(logger)
		nodes[i] = node
		go func() {
			if err := node.Run(ctx); err != nil && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "node %v stopped: %v\n", node.ID().Short(), err)
			}
		}()
	}

	fmt.Printf("%d accounts, %d stake each, %d honest, committee tau=%d threshold=%d final=%d\n",
		*count, *stake, honest, p.TauStep, p.StepThreshold(), p.FinalThreshold())
	if hold > 0 {
		fmt.Printf("partition: halves split for %v from round %d\n", hold, at)
	}

	go feed(ctx, nodes)
	if hold > 0 {
		go split(ctx, bus, nodes[0], *count, hold, at)
	}

	start := time.Now()
	for round := 1; round <= *rounds; round++ {
		if err := waitRound(ctx, nodes, round); err != nil {
			return err
		}
		reportRound(nodes, round, time.Since(start))
	}
	reportTotals(nodes, time.Since(start))
	return nil
}

// feed submits an entry at a rotating node so blocks have something to
// commit.
func feed(ctx context.Context, nodes []*agreementiroh.Node) {
	for i := 0; ; i++ {
		select {
		case <-ctx.Done():
			return
		case <-time.After(200 * time.Millisecond):
		}
		if _, err := nodes[i%len(nodes)].Submit(ctx, fmt.Appendf(nil, `{"sim":%d}`, i)); err != nil {
			return
		}
	}
}

// split drops every message between the two halves of the bus once the
// chain reaches round at, for hold.
func split(ctx context.Context, bus *agreementiroh.MemoryBus, watch *agreementiroh.Node, count int, hold time.Duration, at int) {
	for len(watch.Chain()) < at {
		select {
		case <-ctx.Done():
			return
		case <-time.After(20 * time.Millisecond):
		}
	}
	half := count / 2
	bus.SetDrop(func(from, to int, _ []byte) bool { return (from < half) != (to < half) })
	fmt.Printf("--- partitioned at round %d\n", len(watch.Chain()))
	select {
	case <-ctx.Done():
	case <-time.After(hold):
	}
	bus.SetDrop(nil)
	fmt.Printf("--- healed at round %d\n", len(watch.Chain()))
}

func waitRound(ctx context.Context, nodes []*agreementiroh.Node, round int) error {
	for {
		done := true
		for _, node := range nodes {
			if len(node.Chain()) < round {
				done = false
				break
			}
		}
		if done {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(20 * time.Millisecond):
		}
	}
}

func reportRound(nodes []*agreementiroh.Node, round int, elapsed time.Duration) {
	chain := nodes[0].Chain()
	block := chain[round-1]
	agreed := true
	for _, node := range nodes[1:] {
		other := node.Chain()
		agreed = agreed && len(other) >= round && other[round-1].Hash() == block.Hash()
	}
	tree, err := block.Tree()
	size := int64(-1)
	if err == nil {
		size = tree.Tree.N
	}
	head, _, has := nodes[0].Head()
	final := has && head.Round >= block.Round
	fmt.Printf("round %3d  block %s  entries %2d  tree %4d  agreed %-5v  final %-5v  %v\n",
		round, hexOf(block.Hash())[:12], len(block.Entries), size, agreed, final, elapsed.Round(time.Millisecond))
}

func reportTotals(nodes []*agreementiroh.Node, elapsed time.Duration) {
	var total agreementiroh.Stats
	for _, node := range nodes {
		s := node.Stats()
		total.Rounds += s.Rounds
		total.Final += s.Final
		total.Tentative += s.Tentative
		total.Adopted += s.Adopted
		total.Attempts += s.Attempts
		total.Sent += s.Sent
		total.Received += s.Received
		total.Duplicate += s.Duplicate
		total.Invalid += s.Invalid
		total.Votes += s.Votes
		total.Proposals += s.Proposals
	}
	fmt.Printf("\n%v total\n", elapsed.Round(time.Millisecond))
	fmt.Printf("rounds %d (final %d, tentative %d, adopted %d) in %d attempts\n",
		total.Rounds, total.Final, total.Tentative, total.Adopted, total.Attempts)
	fmt.Printf("messages: %d broadcast, %d received, %d duplicate, %d invalid\n",
		total.Sent, total.Received, total.Duplicate, total.Invalid)
	fmt.Printf("counted: %d votes, %d proposals\n", total.Votes, total.Proposals)
}

// parsePartition parses "3s@r5" into a duration and a round.
func parsePartition(s string) (time.Duration, int, error) {
	if strings.TrimSpace(s) == "" {
		return 0, 0, nil
	}
	dur, round, ok := strings.Cut(s, "@")
	if !ok {
		return 0, 0, fmt.Errorf("parse -partition %q: want \"3s@r5\"", s)
	}
	d, err := time.ParseDuration(dur)
	if err != nil {
		return 0, 0, fmt.Errorf("parse -partition %q: %w", s, err)
	}
	n, err := strconv.Atoi(strings.TrimPrefix(round, "r"))
	if err != nil || n < 1 {
		return 0, 0, fmt.Errorf("parse -partition %q: bad round", s)
	}
	return d, n, nil
}
