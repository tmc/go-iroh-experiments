package agreementiroh

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/tlog"
)

// A netNode is one in-process iroh endpoint with gossip registered.
type netNode struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newNetNode(t *testing.T, ctx context.Context, seed int) *netNode {
	t.Helper()
	sk := testKey(seed)
	ep, err := iroh.Bind(ctx,
		iroh.WithSecretKey(sk),
		iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	// Committed blocks with certificates exceed iroh-gossip's 4 KiB default.
	gg := gossip.NewGossip(ep, gossip.WithMaxMessageSize(1<<20))
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		t.Fatal(err)
	}
	n := &netNode{ep: ep, gossip: gg, router: router}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.router.Shutdown(ctx)
		n.gossip.Shutdown(ctx)
		_ = n.ep.Shutdown(ctx)
	})
	return n
}

func (n *netNode) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

// netCluster is a set of agreement nodes over real loopback gossip.
type netCluster struct {
	genesis  Genesis
	params   Params
	peers    []*netNode
	topics   []*Topic
	nodes    []*Node
	stores   []*blobs.MemStore
	sideJoin func(t *testing.T, ctx context.Context, half func(i int) int)
}

func newNetCluster(t *testing.T, ctx context.Context, n int, p Params) *netCluster {
	t.Helper()
	c := &netCluster{genesis: testGenesis(n, 100), params: p}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	for i := range n {
		c.peers = append(c.peers, newNetNode(t, ctx, i))
	}
	// Every endpoint is bound before any of them subscribes, so each node
	// can bootstrap from all the others and no node depends on being
	// dialed to reach the topic.
	for i, peer := range c.peers {
		var boot []netaddr.EndpointAddr
		for j := range c.peers {
			if j != i {
				boot = append(boot, c.peers[j].addr())
			}
		}
		topic, err := GossipTransport(ctx, peer.gossip, c.genesis, boot)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = topic.Close() })
		store, err := blobs.NewMemStore()
		if err != nil {
			t.Fatal(err)
		}
		node, err := NewNode(testKey(i), topic, store, c.genesis, p)
		if err != nil {
			t.Fatal(err)
		}
		node.SetLogger(logger)
		c.topics, c.nodes, c.stores = append(c.topics, topic), append(c.nodes, node), append(c.stores, store)
	}
	joinCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for i, topic := range c.topics {
		if err := topic.Joined(joinCtx); err != nil {
			t.Fatalf("node %d join: %v", i, err)
		}
	}
	return c
}

func (c *netCluster) run(t *testing.T, ctx context.Context) {
	t.Helper()
	for _, node := range c.nodes {
		go func() {
			if err := node.Run(ctx); err != nil && ctx.Err() == nil {
				t.Errorf("node %v: %v", node.ID().Short(), err)
			}
		}()
	}
}

func (c *netCluster) waitChain(ctx context.Context, rounds int) bool {
	for {
		done := true
		for _, node := range c.nodes {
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
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func (c *netCluster) checkAgreement(t *testing.T) {
	t.Helper()
	want := c.nodes[0].Chain()
	for _, node := range c.nodes[1:] {
		got := node.Chain()
		for i := range min(len(got), len(want)) {
			if got[i].Hash() != want[i].Hash() {
				t.Fatalf("round %d: node %v and node %v hold different blocks",
					i+1, node.ID().Short(), c.nodes[0].ID().Short())
			}
		}
	}
}

// report prints the gossip statistics the experiment is here to measure.
func (c *netCluster) report(t *testing.T, label string) {
	t.Helper()
	var total Stats
	var rounds uint64
	for _, node := range c.nodes {
		s := node.Stats()
		total.Sent += s.Sent
		total.Received += s.Received
		total.Duplicate += s.Duplicate
		total.Invalid += s.Invalid
		total.Votes += s.Votes
		total.Proposals += s.Proposals
		total.Final += s.Final
		total.Tentative += s.Tentative
		total.Adopted += s.Adopted
		total.Attempts += s.Attempts
		rounds += uint64(len(node.Chain()))
	}
	var ctrl, data uint64
	for _, peer := range c.peers {
		m := peer.gossip.Metrics()
		ctrl += m.MsgsCtrlRecv
		data += m.MsgsDataRecv
	}
	if rounds == 0 {
		t.Logf("%s: no rounds committed", label)
		return
	}
	perRound := float64(total.Sent) / float64(rounds)
	dupRatio := float64(total.Duplicate) / float64(max(total.Received, 1))
	t.Logf("%s: %d nodes, %d committed rounds (%d final, %d tentative, %d adopted, %d attempts)",
		label, len(c.nodes), rounds, total.Final, total.Tentative, total.Adopted, total.Attempts)
	t.Logf("%s: broadcast %d, received %d, duplicates %d (%.1f%% suppressed), invalid %d",
		label, total.Sent, total.Received, total.Duplicate, 100*dupRatio, total.Invalid)
	t.Logf("%s: %.1f broadcasts per node-round, %d votes and %d proposals counted",
		label, perRound, total.Votes, total.Proposals)
	t.Logf("%s: gossip wire messages received: %d data, %d control", label, data, ctrl)
}

// TestNetworkAgreement runs ten nodes over real loopback iroh-gossip for
// twenty rounds, submits entries at random nodes, and checks that every
// node holds the same chain and that a tlogiroh client can prove an entry
// against the certificate-backed checkpoint.
func TestNetworkAgreement(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	const nodes = 10
	rounds := 20
	if raceEnabled {
		rounds = 10
	}
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()

	c := newNetCluster(t, ctx, nodes, netParams())
	c.run(t, ctx)

	// Watch one node's finalized stream and verify each certified run, the
	// way an external client would.
	var certified atomic.Int64
	watchCtx, stopWatch := context.WithCancel(ctx)
	defer stopWatch()
	go func() {
		// The last certified block stays at the head of the run so the
		// next certificate's seed has something to be checked against.
		var chain []Block
		var anchored int
		for block, cert := range c.nodes[1].Blocks(watchCtx) {
			chain = append(chain, block)
			if cert.Block != block.Hash() {
				continue // tentative, waiting for a certified descendant
			}
			if err := VerifyChain(c.genesis, c.params, cert, chain); err != nil {
				t.Errorf("certified run ending at round %d: %v", block.Round, err)
				return
			}
			certified.Add(int64(len(chain) - anchored))
			chain, anchored = chain[len(chain)-1:], 1
		}
	}()

	// Submit entries at rotating nodes while the chain grows.
	submitted := make(map[string]bool)
	var wg sync.WaitGroup
	var stop atomic.Bool
	wg.Add(1)
	var mu sync.Mutex
	go func() {
		defer wg.Done()
		for i := 0; !stop.Load(); i++ {
			entry := fmt.Appendf(nil, `{"entry":%d}`, i)
			node := c.nodes[i%nodes]
			if _, err := node.Submit(ctx, entry); err != nil {
				return
			}
			mu.Lock()
			submitted[string(entry)] = true
			mu.Unlock()
			select {
			case <-ctx.Done():
				return
			case <-time.After(150 * time.Millisecond):
			}
		}
	}()

	ok := c.waitChain(ctx, rounds)
	stop.Store(true)
	wg.Wait()
	c.report(t, "twenty rounds")
	if !ok {
		t.Fatal("nodes did not reach twenty rounds")
	}
	c.checkAgreement(t)

	if n := certified.Load(); n == 0 {
		t.Fatal("no block was certified to a watching client")
	} else {
		t.Logf("twenty rounds: %d blocks certified to a watching client", n)
	}

	// Entries submitted must reach blocks.
	var committed int
	for _, b := range c.nodes[0].Chain() {
		committed += len(b.Entries)
	}
	if committed == 0 {
		t.Fatal("no submitted entry reached a block")
	}
	t.Logf("twenty rounds: %d entries committed of %d submitted", committed, len(submitted))

	// A tlogiroh client on any node proves inclusion of an entry against
	// the checkpoint the certificate backs.
	block, cert, has := c.nodes[0].Head()
	if !has {
		t.Fatal("no final block")
	}
	if err := VerifyCertificate(c.genesis.Stake, c.params, cert, block.Hash()); err != nil {
		t.Fatalf("head certificate: %v", err)
	}
	client := c.nodes[nodes-1].Client()
	head, hasHead := client.Head()
	if !hasHead || head.Tree.N == 0 {
		t.Fatalf("client head = %+v, want a non-empty tree", head)
	}
	entry, err := client.Entry(ctx, 0)
	if err != nil {
		t.Fatalf("prove entry 0: %v", err)
	}
	if !submitted[string(entry)] {
		t.Fatalf("entry 0 = %q, which was never submitted", entry)
	}
	var tree tlog.Tree = head.Tree
	t.Logf("twenty rounds: log has %d entries, root %v", tree.N, tree.Hash)
}

// TestNetworkPartition splits the committee in half for several rounds.
// Neither half can reach the vote threshold alone, so finalization stalls;
// once the halves rejoin, the chain resumes with one history.
func TestNetworkPartition(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	const nodes = 10
	ctx, cancel := context.WithTimeout(context.Background(), 110*time.Second)
	defer cancel()

	c := newNetCluster(t, ctx, nodes, netParams())

	// Give each half a gossip topic of its own and route every node's
	// traffic to it while the partition holds. The halves then share no
	// overlay, which is what a dropped link between them amounts to.
	splits := make([]*partition, nodes)
	for i := range c.nodes {
		half := i < nodes/2
		peers := make([]netaddr.EndpointAddr, 0, nodes/2)
		for j := range c.nodes {
			if j != i && (j < nodes/2) == half {
				peers = append(peers, c.peers[j].addr())
			}
		}
		side, err := sideTopic(ctx, c.peers[i].gossip, c.genesis, half, peers)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = side.Close() })
		splits[i] = newPartition(c.topics[i], side)
	}
	// Rebuild the nodes on the partitionable transports.
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	for i := range c.nodes {
		node, err := NewNode(testKey(i), splits[i], c.stores[i], c.genesis, c.params)
		if err != nil {
			t.Fatal(err)
		}
		node.SetLogger(logger)
		c.nodes[i] = node
	}
	c.run(t, ctx)

	if !c.waitChain(ctx, 2) {
		t.Fatal("no progress before the partition")
	}
	before := len(c.nodes[0].Chain())

	for _, s := range splits {
		s.split.Store(true)
	}
	time.Sleep(3 * time.Second)
	stalled := len(c.nodes[0].Chain())
	if stalled > before+1 {
		t.Fatalf("chain grew from %d to %d during the partition", before, stalled)
	}
	c.checkAgreement(t)
	for _, s := range splits {
		s.split.Store(false)
	}

	if !c.waitChain(ctx, stalled+3) {
		t.Fatal("the chain did not resume after healing")
	}
	c.checkAgreement(t)
	c.report(t, "partition and heal")
	t.Logf("partition and heal: %d blocks before, %d during, %d after", before, stalled, len(c.nodes[0].Chain()))
}

// sideTopic subscribes to a topic only one half of the committee joins.
func sideTopic(ctx context.Context, g *gossip.Gossip, genesis Genesis, half bool, peers []netaddr.EndpointAddr) (*Topic, error) {
	side := genesis
	side.Name = fmt.Sprintf("%s/partition/%v", genesis.Name, half)
	return GossipTransport(ctx, g, side, peers)
}

// A partition routes a node's traffic to one of two gossip topics: the
// whole committee's while healed, its own half's while split.
type partition struct {
	main, side *Topic
	split      atomic.Bool
	out        chan []byte
}

func newPartition(main, side *Topic) *partition {
	p := &partition{main: main, side: side, out: make(chan []byte, 1024)}
	go p.forward(main.Messages(), false)
	go p.forward(side.Messages(), true)
	return p
}

func (p *partition) forward(in <-chan []byte, fromSide bool) {
	for msg := range in {
		if p.split.Load() != fromSide {
			continue
		}
		select {
		case p.out <- msg:
		default:
		}
	}
}

func (p *partition) Messages() <-chan []byte { return p.out }

func (p *partition) Broadcast(ctx context.Context, msg []byte) error {
	if p.split.Load() {
		return p.side.Broadcast(ctx, msg)
	}
	return p.main.Broadcast(ctx, msg)
}
