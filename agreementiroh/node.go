package agreementiroh

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"iter"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
	"lukechampine.com/blake3"
)

// A BlobStore holds the log entries and block payloads a node exchanges.
// [blobs.MemStore] implements it.
type BlobStore interface {
	Add(data []byte) (blobs.Hash, error)
	Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error)
}

// MaxBlockEntries bounds how many entries one block commits.
const MaxBlockEntries = 64

const (
	// maxFutureMessages bounds the per-round backlog a node keeps for a
	// round it has not reached.
	maxFutureMessages = 4096

	// maxFutureRounds bounds how far ahead a node buffers at all. A node
	// further behind than this catches up on certificates, not on votes.
	maxFutureRounds = 8

	// maxSeen bounds the set of message digests a node remembers. It is
	// large enough to cover several rounds of traffic; forgetting older
	// digests only risks recounting a message a tally already dropped.
	maxSeen = 1 << 16

	// maxRoundAttempts bounds how many attempts at agreement one round may
	// make. A step number is chosen by whoever sends the vote, so without
	// this an account could grind one to the top of the step space and
	// drag every node with it.
	maxRoundAttempts = 1024

	// maxRawBlocks bounds the unchecked block payloads a round holds.
	maxRawBlocks = 64

	// maxPool bounds the candidate entries a node keeps for proposers.
	maxPool = 4096
)

var (
	// errDecided unwinds an agreement round that a peer's certificate
	// settled before this node's own votes did.
	errDecided = errors.New("agreementiroh: round decided by certificate")

	// errAttempt unwinds an attempt at binary agreement that the rest of
	// the committee has already left behind.
	errAttempt = errors.New("agreementiroh: a later attempt is under way")
)

// Stats counts what a node sent, received, and dropped. It is the
// gossip-substrate measurement this experiment reports.
type Stats struct {
	Rounds     uint64 // rounds started
	Final      uint64 // rounds that ended final
	Tentative  uint64 // rounds that ended tentative
	Adopted    uint64 // rounds settled by a peer's certificate
	Attempts   uint64 // binary agreement attempts, one per round at best
	Sent       uint64 // messages broadcast
	Received   uint64 // messages received, duplicates included
	Duplicate  uint64 // received messages seen before, byte for byte
	Invalid    uint64 // received messages dropped by verification
	Votes      uint64 // votes counted
	Proposals  uint64 // proposals accepted
	BlocksSeen uint64 // block payloads received
	Entries    uint64 // candidate entries received
}

// A finalized block and the certificate that made it final. A block whose
// round ended tentative carries a zero certificate until a later final
// block extends it.
type finalized struct {
	block Block
	cert  Certificate
	final bool
}

// A Node is one staked account running the protocol: it proposes blocks,
// votes, finalizes, and keeps the log the committee agrees on. A Node is
// safe for concurrent use.
type Node struct {
	genesis Genesis
	params  Params
	sk      key.SecretKey
	id      key.EndpointID
	vrfKey  vrf.PrivateKey
	weight  uint64
	total   uint64
	tp      Transport
	store   BlobStore
	log     *slog.Logger
	client  *tlogiroh.Client

	mu        sync.Mutex
	changed   chan struct{}
	led       *ledger
	rs        *roundState
	chain     []finalized
	reported  int // chain entries already yielded as final
	entries   map[blobs.Hash][]byte
	pool      []blobs.Hash
	committed map[blobs.Hash]bool
	seen      map[[32]byte]bool
	future    map[uint64][][]byte
	replies   chan []byte
	subs      map[chan finalized]struct{}
	stats     Stats
}

// NewNode returns a node for the account holding sk, exchanging messages on
// tp and storing entries and blocks in store. Run drives it.
func NewNode(sk key.SecretKey, tp Transport, store BlobStore, genesis Genesis, p Params) (*Node, error) {
	if err := genesis.Check(); err != nil {
		return nil, err
	}
	if err := p.Check(); err != nil {
		return nil, err
	}
	id := sk.Public().EndpointID()
	weight := genesis.Stake[id]
	if weight == 0 {
		return nil, fmt.Errorf("agreementiroh: account %v holds no stake", id.Short())
	}
	led, err := newLedger(context.Background(), genesis)
	if err != nil {
		return nil, err
	}
	policy, err := Policy(genesis, 1)
	if err != nil {
		return nil, err
	}
	n := &Node{
		genesis:   genesis,
		params:    p,
		sk:        sk,
		id:        id,
		vrfKey:    VRFKey(sk),
		weight:    weight,
		total:     genesis.Total(),
		tp:        tp,
		store:     store,
		log:       slog.Default(),
		client:    tlogiroh.NewClient(policy, led.op.Source()),
		changed:   make(chan struct{}),
		led:       led,
		entries:   make(map[blobs.Hash][]byte),
		committed: make(map[blobs.Hash]bool),
		seen:      make(map[[32]byte]bool),
		future:    make(map[uint64][][]byte),
		replies:   make(chan []byte, 64),
		subs:      make(map[chan finalized]struct{}),
	}
	return n, nil
}

// SetLogger sets where the node reports round outcomes. The default is
// [slog.Default]. Call it before Run.
func (n *Node) SetLogger(l *slog.Logger) { n.log = l }

// ID returns the node's endpoint id, which is its account.
func (n *Node) ID() key.EndpointID { return n.id }

// Client returns a tlogiroh client over the node's own tiles, holding the
// checkpoint of the latest final block; a tentative round adds no
// checkpoint, and the next final one covers it. The client's policy
// accepts checkpoints cosigned by any one staked account, and
// [VerifyCertificate] is the stake-weighted rule that cosignature stands
// for.
func (n *Node) Client() *tlogiroh.Client { return n.client }

// Stats returns a snapshot of the node's message counters.
func (n *Node) Stats() Stats {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.stats
}

// Head returns the latest final block and its certificate.
func (n *Node) Head() (Block, Certificate, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	for i := len(n.chain) - 1; i >= 0; i-- {
		if n.chain[i].final {
			return n.chain[i].block, n.chain[i].cert, true
		}
	}
	return Block{}, Certificate{}, false
}

// Chain returns the node's blocks in round order, final and tentative.
func (n *Node) Chain() []Block {
	n.mu.Lock()
	defer n.mu.Unlock()
	out := make([]Block, len(n.chain))
	for i, f := range n.chain {
		out[i] = f.block
	}
	return out
}

// Blocks yields blocks as they become final, in round order, until ctx is
// done. A block whose own round ended tentative is yielded with the
// certificate of the later final block that settled it, so the certificate
// may name a descendant; [VerifyChain] over the run of blocks up to that
// descendant is what checks it.
func (n *Node) Blocks(ctx context.Context) iter.Seq2[Block, Certificate] {
	return func(yield func(Block, Certificate) bool) {
		ch := make(chan finalized, 64)
		n.mu.Lock()
		backlog := make([]finalized, 0, n.reported)
		for _, f := range n.chain[:n.reported] {
			backlog = append(backlog, f)
		}
		n.subs[ch] = struct{}{}
		n.mu.Unlock()
		defer func() {
			n.mu.Lock()
			delete(n.subs, ch)
			n.mu.Unlock()
		}()
		for _, f := range backlog {
			if !yield(f.block, f.cert) {
				return
			}
		}
		for {
			select {
			case <-ctx.Done():
				return
			case f := <-ch:
				if !yield(f.block, f.cert) {
					return
				}
			}
		}
	}
}

// Submit stores entry, offers it to the round's proposers, and returns its
// blob hash. It is in the log once a block commits it.
func (n *Node) Submit(ctx context.Context, entry []byte) (blobs.Hash, error) {
	if len(entry) == 0 {
		return blobs.Hash{}, errors.New("agreementiroh: empty entry")
	}
	hash, err := n.store.Add(entry)
	if err != nil {
		return blobs.Hash{}, fmt.Errorf("agreementiroh: store entry: %w", err)
	}
	n.mu.Lock()
	n.offer(hash, entry)
	n.signal()
	n.mu.Unlock()
	if err := n.broadcast(ctx, kindEntry, entry); err != nil {
		return hash, err
	}
	return hash, nil
}

// offer records a candidate entry. It runs with n.mu held and drops
// entries once the pool is full: a node offers proposers what it has room
// for, and a flood must not grow it without bound.
func (n *Node) offer(hash blobs.Hash, entry []byte) {
	if _, ok := n.entries[hash]; ok || n.committed[hash] || len(n.pool) >= maxPool {
		return
	}
	n.entries[hash] = entry
	n.pool = append(n.pool, hash)
}

// signal wakes everything waiting on node state. It runs with n.mu held.
func (n *Node) signal() {
	close(n.changed)
	n.changed = make(chan struct{})
}

func (n *Node) broadcast(ctx context.Context, kind byte, payload []byte) error {
	n.mu.Lock()
	n.stats.Sent++
	n.mu.Unlock()
	if err := n.tp.Broadcast(ctx, envelope(kind, payload)); err != nil {
		return fmt.Errorf("agreementiroh: broadcast: %w", err)
	}
	return nil
}

// Run drives the node until ctx is done.
func (n *Node) Run(ctx context.Context) error {
	go n.receive(ctx)
	go n.reply(ctx)
	for ctx.Err() == nil {
		if err := n.round(ctx); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
	return ctx.Err()
}

// reply broadcasts the answers to block requests. Answering from the
// receive path would take the node's lock twice over.
func (n *Node) reply(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case msg := <-n.replies:
			if err := n.tp.Broadcast(ctx, msg); err != nil {
				return
			}
			n.mu.Lock()
			n.stats.Sent++
			n.mu.Unlock()
		}
	}
}

func (n *Node) receive(ctx context.Context) {
	msgs := n.tp.Messages()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-msgs:
			if !ok {
				return
			}
			n.deliver(msg)
		}
	}
}

// deliver files one received message.
func (n *Node) deliver(msg []byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.stats.Received++
	digest := blake3.Sum256(msg)
	if n.seen[digest] {
		n.stats.Duplicate++
		return
	}
	if len(n.seen) >= maxSeen {
		clear(n.seen)
	}
	n.seen[digest] = true
	kind, payload, ok := openEnvelope(msg)
	if !ok {
		n.stats.Invalid++
		return
	}
	if n.handle(kind, payload) {
		n.signal()
	}
}

// handle dispatches one verified-envelope message and reports whether it
// changed anything a waiter cares about. It runs with n.mu held and
// buffers anything addressed to a round the node has not reached.
func (n *Node) handle(kind byte, payload []byte) bool {
	round, ok := messageRound(kind, payload)
	if !ok {
		n.stats.Invalid++
		return false
	}
	horizon := uint64(maxFutureRounds)
	if n.rs != nil {
		horizon += n.rs.round
	}
	switch {
	case n.rs == nil, round > n.rs.round:
		if kind == kindEntry {
			break // entries belong to no round
		}
		if round > horizon {
			return false // too far ahead to be worth holding
		}
		if len(n.future[round]) < maxFutureMessages {
			n.future[round] = append(n.future[round], envelope(kind, payload))
		}
		return false
	case round < n.rs.round:
		if kind != kindEntry {
			return false // stale
		}
	}
	switch kind {
	case kindEntry:
		n.stats.Entries++
		n.keep(payload)
	case kindBlock:
		n.stats.BlocksSeen++
		var b Block
		if err := b.UnmarshalBinary(payload); err != nil {
			n.stats.Invalid++
			return false
		}
		if len(n.rs.raw) >= maxRawBlocks {
			return false
		}
		n.rs.raw[b.Hash()] = slices.Clone(payload)
	case kindProposal:
		var p Proposal
		if err := p.UnmarshalBinary(payload); err != nil {
			n.stats.Invalid++
			return false
		}
		return n.addProposal(p)
	case kindVote:
		var v Vote
		if err := v.UnmarshalBinary(payload); err != nil {
			n.stats.Invalid++
			return false
		}
		return n.addVote(v)
	case kindFinal:
		return n.addFinal(payload)
	case kindWant:
		n.answerWant(payload)
		return false
	}
	return true
}

// keep stores an entry payload in the blob store and offers it to
// proposers. It runs with n.mu held.
func (n *Node) keep(entry []byte) {
	hash, err := n.store.Add(entry)
	if err != nil {
		n.log.Warn("store entry", "node", n.id.Short(), "err", err)
		return
	}
	n.offer(hash, entry)
}

// answerWant re-gossips a block another node agreed on but does not hold,
// together with the entries it commits. Only a block this node has checked
// is served, so a request cannot turn the node into a relay for a payload
// it never validated. It runs with n.mu held.
func (n *Node) answerWant(payload []byte) {
	_, rest, err := readU64(payload)
	if err != nil {
		n.stats.Invalid++
		return
	}
	want, rest, err := readFixed(rest, 32)
	if err != nil || len(rest) != 0 {
		n.stats.Invalid++
		return
	}
	block, ok := n.block([32]byte(want))
	if !ok {
		return
	}
	data, err := block.MarshalBinary()
	if err != nil {
		return
	}
	n.push(envelope(kindBlock, data))
	for _, h := range block.Entries {
		if entry, held := n.entries[h]; held {
			n.push(envelope(kindEntry, entry))
		}
	}
}

// push queues a message for the reply goroutine, dropping it if the queue
// is full: another node will answer, or the requester will ask again.
func (n *Node) push(msg []byte) {
	select {
	case n.replies <- msg:
	default:
	}
}

// messageRound reports the round a message belongs to. Entries belong to
// none and report zero.
func messageRound(kind byte, payload []byte) (uint64, bool) {
	switch kind {
	case kindEntry:
		return 0, true
	case kindBlock, kindProposal, kindVote, kindWant:
		r, _, err := readU64(payload)
		return r, err == nil
	case kindFinal:
		block, _, err := readBytes(payload)
		if err != nil {
			return 0, false
		}
		r, _, err := readU64(block)
		return r, err == nil
	}
	return 0, false
}

func (n *Node) addProposal(p Proposal) bool {
	rs := n.rs
	priority, err := p.Verify(n.genesis.Stake, n.params, rs.seed)
	if err != nil {
		n.stats.Invalid++
		return false
	}
	n.stats.Proposals++
	if rs.hasBest && bytes.Compare(priority[:], rs.bestPriority[:]) >= 0 {
		return false
	}
	rs.bestPriority, rs.bestBlock, rs.hasBest = priority, p.Block, true
	return true
}

func (n *Node) addVote(v Vote) bool {
	rs := n.rs
	attempt := v.Step / attemptStride
	if v.Step != StepFinal && attempt >= maxRoundAttempts {
		n.stats.Invalid++
		return false
	}
	// Look the tally up without creating it: an unverified vote must not
	// be able to allocate one for a step of its choosing.
	if t := rs.steps[v.Step]; t != nil && t.voted[v.Voter] {
		return false
	}
	j, err := v.Verify(n.genesis.Stake, n.params, rs.seed)
	if err != nil {
		n.stats.Invalid++
		return false
	}
	n.stats.Votes++
	t := rs.tally(v.Step)
	if v.Step != StepFinal {
		// Follow a later attempt only once enough weight has spoken in it
		// to rule out a single account having invented it. Honest nodes
		// leave an attempt together, so they cross this bar together.
		rs.weight[attempt] += j
		if attempt > rs.maxAttempt && rs.weight[attempt] >= n.params.StepThreshold()/2 {
			rs.maxAttempt = attempt
		}
	}
	t.voted[v.Voter] = true
	t.counts[v.Value] += j
	if v.Step == StepFinal {
		t.final[v.Voter] = v
	}
	// The common coin of a step is the smallest sub-user digest seen in it,
	// which is also how proposals are prioritized.
	if p, ok := Priority(v.VRFHash, j); ok {
		if !t.hasCoin || bytes.Compare(p[:], t.coin[:]) < 0 {
			t.coin, t.hasCoin = p, true
		}
	}
	return true
}

// addFinal accepts a peer's committed block: its payload, the entries it
// commits, and its certificate, which is empty when the peer's round ended
// tentative. The entries and the payload are kept either way, since a node
// can agree on a block whose bytes never reached it.
//
// A certificate settles the round only if it names this node's round and
// this node's seed, and only if the block it names checks out here.
// Sortition is a function of the seed, so a certificate carrying a seed of
// its sender's choosing proves nothing at all.
func (n *Node) addFinal(payload []byte) bool {
	blockData, rest, err := readBytes(payload)
	if err != nil {
		n.stats.Invalid++
		return false
	}
	certData, rest, err := readBytes(rest)
	if err != nil {
		n.stats.Invalid++
		return false
	}
	var b Block
	var cert Certificate
	if err := b.UnmarshalBinary(blockData); err != nil {
		n.stats.Invalid++
		return false
	}
	if err := cert.UnmarshalBinary(certData); err != nil {
		n.stats.Invalid++
		return false
	}
	for len(rest) > 0 {
		var entry []byte
		if entry, rest, err = readBytes(rest); err != nil {
			n.stats.Invalid++
			return false
		}
		n.keep(entry)
	}
	if n.rs == nil || b.Round != n.rs.round || b.Prev != n.rs.prev {
		return true
	}
	hash := b.Hash()
	if len(n.rs.raw) < maxRawBlocks {
		n.rs.raw[hash] = blockData
	}
	if n.rs.decided != nil || len(cert.Votes) == 0 {
		return true
	}
	if cert.Round != n.rs.round || cert.Seed != n.rs.seed {
		n.stats.Invalid++
		return true
	}
	if err := VerifyCertificate(n.genesis.Stake, n.params, cert, hash); err != nil {
		n.stats.Invalid++
		return true
	}
	// The certificate proves the committee chose this block; it does not
	// prove the block is well formed against this node's ledger, and a
	// block that is not cannot be applied.
	checked, ok := n.block(hash)
	if !ok {
		return true
	}
	n.rs.decided = &finalized{block: checked, cert: cert, final: true}
	return true
}

// A roundState is everything one round accumulates.
type roundState struct {
	round     uint64
	seed      [32]byte
	prev      [32]byte
	emptyHash [32]byte

	raw    map[[32]byte][]byte // received block payloads, not yet checked
	blocks map[[32]byte]Block  // checked blocks
	bad    map[[32]byte]bool   // payloads that failed their check

	bestPriority [32]byte
	bestBlock    [32]byte
	hasBest      bool

	attempt    uint64            // the attempt at binary agreement this node is on
	maxAttempt uint64            // the highest attempt enough weight has spoken in
	weight     map[uint64]uint64 // verified vote weight seen per attempt

	steps   map[uint64]*tally
	decided *finalized
}

// A tally counts one step's votes.
type tally struct {
	counts  map[[32]byte]uint64
	voted   map[key.EndpointID]bool
	final   map[key.EndpointID]Vote
	coin    [32]byte
	hasCoin bool
}

func (rs *roundState) tally(step uint64) *tally {
	t := rs.steps[step]
	if t == nil {
		t = &tally{
			counts: make(map[[32]byte]uint64),
			voted:  make(map[key.EndpointID]bool),
			final:  make(map[key.EndpointID]Vote),
		}
		rs.steps[step] = t
	}
	return t
}

// beginRound builds the state of the next round from the committed chain
// and replays the messages buffered for it.
func (n *Node) beginRound() uint64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	round := uint64(len(n.chain)) + 1
	prev := n.genesis.Hash()
	seed := n.genesis.Seed()
	if len(n.chain) > 0 {
		last := n.chain[len(n.chain)-1].block
		prev, seed = last.Hash(), last.Seed
	}
	empty := EmptyBlock(round, prev, seed, n.led.checkpoint)
	n.rs = &roundState{
		round:     round,
		seed:      seed,
		prev:      prev,
		emptyHash: empty.Hash(),
		weight:    make(map[uint64]uint64),
		raw:       make(map[[32]byte][]byte),
		blocks:    map[[32]byte]Block{empty.Hash(): empty},
		bad:       make(map[[32]byte]bool),
		steps:     make(map[uint64]*tally),
	}
	n.stats.Rounds++
	buffered := n.future[round]
	for stale := range n.future {
		if stale <= round {
			delete(n.future, stale)
		}
	}
	for _, msg := range buffered {
		if kind, payload, ok := openEnvelope(msg); ok {
			n.handle(kind, payload)
		}
	}
	n.signal()
	return round
}

// block returns a checked block by hash. It runs with n.mu held and
// reports false while the payload or the entries it commits are missing.
func (n *Node) block(hash [32]byte) (Block, bool) {
	rs := n.rs
	if b, ok := rs.blocks[hash]; ok {
		return b, true
	}
	data, ok := rs.raw[hash]
	if !ok || rs.bad[hash] {
		return Block{}, false
	}
	b, err := n.check(data)
	if err != nil {
		if errors.Is(err, errMissingEntry) {
			return Block{}, false // may become checkable when entries arrive
		}
		rs.bad[hash] = true
		n.stats.Invalid++
		return Block{}, false
	}
	rs.blocks[hash] = b
	return b, true
}

var errMissingEntry = errors.New("agreementiroh: entry payload not held")

// check validates a block payload against the round and the ledger. It runs
// with n.mu held.
func (n *Node) check(data []byte) (Block, error) {
	rs := n.rs
	var b Block
	if err := b.UnmarshalBinary(data); err != nil {
		return Block{}, err
	}
	switch {
	case b.Round != rs.round:
		return Block{}, fmt.Errorf("agreementiroh: block for round %d, want %d", b.Round, rs.round)
	case b.Prev != rs.prev:
		return Block{}, errors.New("agreementiroh: block does not extend the chain")
	case len(b.Entries) > MaxBlockEntries:
		return Block{}, fmt.Errorf("agreementiroh: block commits %d entries", len(b.Entries))
	case b.Proposer.IsZero():
		if b.Hash() != rs.emptyHash {
			return Block{}, errors.New("agreementiroh: unproposed block is not the empty block")
		}
		return b, nil
	case n.genesis.Stake[b.Proposer] == 0:
		return Block{}, errors.New("agreementiroh: block from an unstaked proposer")
	}
	proposer := b.Proposer.Bytes()
	pk, err := vrf.ParsePublicKey(proposer[:])
	if err != nil {
		return Block{}, fmt.Errorf("agreementiroh: block proposer key: %w", err)
	}
	out, err := vrf.Verify(pk, seedInput(rs.seed, rs.round), b.SeedProof)
	if err != nil {
		return Block{}, fmt.Errorf("agreementiroh: block seed proof: %w", err)
	}
	if b.Seed != [32]byte(out[:32]) {
		return Block{}, errors.New("agreementiroh: block seed does not match its proof")
	}
	payloads := make([][]byte, len(b.Entries))
	for i, h := range b.Entries {
		if i > 0 && bytes.Compare(b.Entries[i-1][:], h[:]) >= 0 {
			return Block{}, errors.New("agreementiroh: block entries out of order")
		}
		entry, ok := n.entries[h]
		if !ok {
			return Block{}, errMissingEntry
		}
		payloads[i] = entry
	}
	text, err := n.led.text(payloads)
	if err != nil {
		return Block{}, err
	}
	if !bytes.Equal(text, b.Checkpoint) {
		return Block{}, errors.New("agreementiroh: block checkpoint does not cover its entries")
	}
	return b, nil
}

// propose runs proposer sortition and, when selected, builds and gossips a
// block.
func (n *Node) propose(ctx context.Context) error {
	n.mu.Lock()
	rs := n.rs
	seed, round, prev := rs.seed, rs.round, rs.prev
	n.mu.Unlock()

	hash, proof, j, err := Sortition(n.vrfKey, seed, RoleProposer, round, 0, n.params.TauProposer, n.weight, n.total)
	if err != nil {
		return err
	}
	if j == 0 {
		return nil
	}
	seedProof, err := n.vrfKey.Prove(seedInput(seed, round))
	if err != nil {
		return fmt.Errorf("agreementiroh: prove next seed: %w", err)
	}
	next, err := seedProof.Hash()
	if err != nil {
		return fmt.Errorf("agreementiroh: hash next seed: %w", err)
	}

	n.mu.Lock()
	hashes, payloads := n.candidates()
	text, err := n.led.text(payloads)
	n.mu.Unlock()
	if err != nil {
		return err
	}
	b := Block{
		Round:      round,
		Prev:       prev,
		Seed:       [32]byte(next[:32]),
		SeedProof:  seedProof,
		Proposer:   n.id,
		Entries:    hashes,
		Checkpoint: text,
	}
	data, err := b.MarshalBinary()
	if err != nil {
		return err
	}
	p := Proposal{Round: round, Block: b.Hash(), Proposer: n.id, VRFHash: hash, Proof: proof, J: j}
	p.Sign(n.sk)
	pdata, err := p.MarshalBinary()
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.rs.blocks[b.Hash()] = b
	n.addProposal(p)
	n.signal()
	n.mu.Unlock()
	if err := n.broadcast(ctx, kindBlock, data); err != nil {
		return err
	}
	return n.broadcast(ctx, kindProposal, pdata)
}

// candidates returns the entries a block would commit, in hash order. It
// runs with n.mu held.
func (n *Node) candidates() ([]blobs.Hash, [][]byte) {
	pool := slices.Clone(n.pool)
	sortEntries(pool)
	pool = slices.Compact(pool)
	if len(pool) > MaxBlockEntries {
		pool = pool[:MaxBlockEntries]
	}
	payloads := make([][]byte, 0, len(pool))
	hashes := make([]blobs.Hash, 0, len(pool))
	for _, h := range pool {
		entry, ok := n.entries[h]
		if !ok || n.committed[h] {
			continue
		}
		hashes = append(hashes, h)
		payloads = append(payloads, entry)
	}
	return hashes, payloads
}

// round runs one round of the protocol: proposal, reduction, binary
// agreement, and the final-versus-tentative decision, then commits.
func (n *Node) round(ctx context.Context) error {
	round := n.beginRound()
	if err := n.propose(ctx); err != nil {
		return err
	}
	if err := n.sleep(ctx, n.params.LambdaProposal); err != nil {
		return n.adopt(ctx, err)
	}
	hblock, err := n.chooseBlock(ctx)
	if err != nil {
		return n.adopt(ctx, err)
	}
	for {
		n.mu.Lock()
		attempt := max(n.rs.attempt, n.rs.maxAttempt)
		n.rs.attempt = attempt
		n.stats.Attempts++
		n.mu.Unlock()
		base := attempt * attemptStride
		if base+attemptStride >= StepFinal {
			return fmt.Errorf("agreementiroh: round %d exhausted its step space", round)
		}
		value, final, ok, err := n.attempt(ctx, base, hblock)
		switch {
		case errors.Is(err, errAttempt):
			continue // the committee has moved on; follow it
		case err != nil:
			return n.adopt(ctx, err)
		case !ok:
			// The paper halts here. A partitioned node that halted could
			// never rejoin, so start again in a step space of its own,
			// where the votes of this attempt cannot be mistaken for the
			// next one's.
			n.log.Debug("binary agreement did not converge", "node", n.id.Short(), "round", round, "attempt", attempt)
			n.mu.Lock()
			n.rs.attempt = attempt + 1
			n.mu.Unlock()
			continue
		}
		return n.finalize(ctx, value, final)
	}
}

// attempt runs one attempt at agreement in the step space based at base:
// reduction, binary agreement, and the count of final votes that decides
// between a final and a tentative block. It reports ok=false when binary
// agreement used up its step budget without converging.
func (n *Node) attempt(ctx context.Context, base uint64, hblock [32]byte) (value [32]byte, final, ok bool, err error) {
	reduced, err := n.reduction(ctx, base, hblock)
	if err != nil {
		return value, false, false, err
	}
	if value, ok, err = n.binaryBA(ctx, base, reduced); err != nil || !ok {
		return value, false, ok, err
	}
	agreed, counted, err := n.countVotes(ctx, StepFinal, n.params.FinalThreshold(), n.params.LambdaStep)
	if err != nil {
		return value, false, false, err
	}
	return value, counted && agreed == value, true, nil
}

// adopt turns an abandoned round into a commit of the block a peer's
// certificate settled it with, and passes any other error through.
func (n *Node) adopt(ctx context.Context, err error) error {
	if !errors.Is(err, errDecided) {
		return err
	}
	n.mu.Lock()
	decided := n.rs.decided
	n.stats.Adopted++
	n.mu.Unlock()
	return n.commit(ctx, decided.block, decided.cert, true)
}

// sleep waits for d, returning early when a certificate settles the round.
func (n *Node) sleep(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()
	for {
		n.mu.Lock()
		decided := n.rs.decided != nil
		changed := n.changed
		n.mu.Unlock()
		if decided {
			return errDecided
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return nil
		case <-changed:
		}
	}
}

// chooseBlock returns the hash the node enters reduction with: the block of
// the lowest-priority proposal it has seen and can check, or the round's
// empty block if none arrives within LambdaBlock.
func (n *Node) chooseBlock(ctx context.Context) ([32]byte, error) {
	timer := time.NewTimer(n.params.LambdaBlock)
	defer timer.Stop()
	for {
		n.mu.Lock()
		if n.rs.decided != nil {
			n.mu.Unlock()
			return [32]byte{}, errDecided
		}
		empty, want, has := n.rs.emptyHash, n.rs.bestBlock, n.rs.hasBest
		var ok bool
		if has {
			_, ok = n.block(want)
		}
		changed := n.changed
		n.mu.Unlock()
		if has && ok {
			return want, nil
		}
		select {
		case <-ctx.Done():
			return empty, ctx.Err()
		case <-timer.C:
			return empty, nil
		case <-changed:
		}
	}
}

// finalize resolves the agreed hash to a block, builds the certificate when
// the round was final, and commits.
func (n *Node) finalize(ctx context.Context, value [32]byte, final bool) error {
	block, err := n.awaitBlock(ctx, value)
	if err != nil {
		return n.adopt(ctx, err)
	}
	var cert Certificate
	if final {
		n.mu.Lock()
		cert = Certificate{Round: n.rs.round, Seed: n.rs.seed, Block: value}
		for _, v := range n.rs.tally(StepFinal).final {
			if v.Value == value {
				cert.Votes = append(cert.Votes, v)
			}
		}
		n.mu.Unlock()
		slices.SortFunc(cert.Votes, func(a, b Vote) int { return a.Voter.Compare(b.Voter) })
		if err := VerifyCertificate(n.genesis.Stake, n.params, cert, value); err != nil {
			n.log.Warn("final votes do not make a certificate", "node", n.id.Short(), "err", err)
			cert, final = Certificate{}, false
		}
	}
	return n.commit(ctx, block, cert, final)
}

// awaitBlock waits until the node holds the agreed block, since agreement
// can settle on a block whose payload or entries never reached this node.
// It asks the committee for the block while it waits: one lost gossip
// message must not strand a node in a round forever.
func (n *Node) awaitBlock(ctx context.Context, hash [32]byte) (Block, error) {
	ask := time.NewTicker(n.params.LambdaStep)
	defer ask.Stop()
	for {
		n.mu.Lock()
		if n.rs.decided != nil {
			n.mu.Unlock()
			return Block{}, errDecided
		}
		b, ok := n.block(hash)
		round := n.rs.round
		changed := n.changed
		n.mu.Unlock()
		if ok {
			return b, nil
		}
		select {
		case <-ctx.Done():
			return Block{}, ctx.Err()
		case <-ask.C:
			if err := n.broadcast(ctx, kindWant, append(appendU64(nil, round), hash[:]...)); err != nil {
				return Block{}, err
			}
		case <-changed:
		}
	}
}

// commit appends a block to the node's chain: it applies the entries to the
// ledger, records the block, reports newly final blocks, and gossips the
// certificate so a node that missed the round can catch up.
func (n *Node) commit(ctx context.Context, block Block, cert Certificate, final bool) error {
	n.mu.Lock()
	payloads := make([][]byte, len(block.Entries))
	for i, h := range block.Entries {
		entry, ok := n.entries[h]
		if !ok {
			n.mu.Unlock()
			return fmt.Errorf("agreementiroh: committing round %d without entry %v", block.Round, h.Short())
		}
		payloads[i] = entry
	}
	err := n.led.apply(ctx, payloads, block.Checkpoint)
	if err != nil {
		n.mu.Unlock()
		return err
	}
	for _, h := range block.Entries {
		n.committed[h] = true
		delete(n.entries, h) // the ledger holds it now
	}
	n.pool = slices.DeleteFunc(n.pool, func(h blobs.Hash) bool { return n.committed[h] })
	n.chain = append(n.chain, finalized{block: block, cert: cert, final: final})
	if final {
		n.stats.Final++
		for i := n.reported; i < len(n.chain); i++ {
			if !n.chain[i].final {
				// A tentative block becomes final when a later final block
				// extends it; it borrows that block's certificate.
				n.chain[i].cert = cert
			}
			for ch := range n.subs {
				select {
				case ch <- n.chain[i]:
				default:
				}
			}
		}
		n.reported = len(n.chain)
	} else {
		n.stats.Tentative++
	}
	n.signal()
	n.mu.Unlock()

	hash := block.Hash()
	n.log.Debug("committed", "node", n.id.Short(), "round", block.Round,
		"block", fmt.Sprintf("%x", hash[:6]), "final", final, "entries", len(block.Entries))

	// Cosign only what a certificate stands behind. The node's cosignature
	// is its statement that VerifyCertificate accepted; a tentative round
	// has nothing for it to accept, and a later final block's checkpoint
	// covers the tentative rounds before it anyway.
	if final {
		msg, err := SignCheckpoint(n.genesis, n.sk, block.Checkpoint)
		if err != nil {
			return err
		}
		if _, err := n.client.Update(ctx, msg); err != nil {
			return fmt.Errorf("agreementiroh: update client: %w", err)
		}
	}
	// Gossip the block whether or not it is final: a peer can have agreed
	// on it without ever receiving its bytes, and a tentative round issues
	// no certificate to carry them.
	return n.broadcastFinal(ctx, block, cert, payloads)
}

// broadcastFinal gossips a committed block with the entries it commits and
// its certificate, which is all a node that missed the round needs. The
// bytes are identical on every node that committed the same block, so
// gossip suppresses all but the first copy.
func (n *Node) broadcastFinal(ctx context.Context, block Block, cert Certificate, payloads [][]byte) error {
	blockData, err := block.MarshalBinary()
	if err != nil {
		return err
	}
	certData, err := cert.MarshalBinary()
	if err != nil {
		return err
	}
	payload := appendBytes(nil, blockData)
	payload = appendBytes(payload, certData)
	for _, entry := range payloads {
		payload = appendBytes(payload, entry)
	}
	return n.broadcast(ctx, kindFinal, payload)
}
