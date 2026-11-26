package notaryiroh

import (
	"bytes"
	"context"
	"crypto/rand"
	"maps"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

// testNode is one in-process iroh endpoint with gossip registered, plus any
// extra protocol handlers. It follows tlogiroh's network test setup.
type testNode struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newTestNode(t *testing.T, ctx context.Context, extra map[string]iroh.ProtocolHandler) *testNode {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	gg := gossip.NewGossip(ep)
	handlers := map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}
	maps.Copy(handlers, extra)
	router, err := iroh.NewRouter(ep, handlers, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		t.Fatal(err)
	}
	n := &testNode{ep: ep, gossip: gg, router: router}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = n.router.Shutdown(ctx)
		n.gossip.Shutdown(ctx)
		_ = n.ep.Shutdown(ctx)
	})
	return n
}

func (n *testNode) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

func (n *testNode) join(t *testing.T, ctx context.Context, id gossip.TopicID, bootstrap []netaddr.EndpointAddr) *gossip.Topic {
	t.Helper()
	topic, err := n.gossip.Subscribe(ctx, id, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = topic.Close() })
	return topic
}

// blobStreamHandler serves every stream of a blobs-ALPN connection from a
// local store.
type blobStreamHandler struct {
	store blobs.Store
}

func (h blobStreamHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
		return conn.AcceptStream(ctx)
	}, h.store)
}

// TestNetworkNotarizeAssessRevoke runs the whole ecosystem over real
// loopback endpoints: a log operator, two independent notaries with a K=2
// policy, a witness cosigning checkpoints, a developer submitting a signed
// binary, and an assessor. The developer collects a ticket, the assessor
// accepts it, one notary revokes the cdhash, and the assessor refuses it.
func TestNetworkNotarizeAssessRevoke(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// The log operator.
	opSkey, opVkey, err := note.GenerateKey(rand.Reader, testOrigin)
	if err != nil {
		t.Fatal(err)
	}
	opSigner, err := note.NewSigner(opSkey)
	if err != nil {
		t.Fatal(err)
	}
	opVerifier, err := note.NewVerifier(opVkey)
	if err != nil {
		t.Fatal(err)
	}
	log, err := tlogiroh.NewOperator(testOrigin, opSigner)
	if err != nil {
		t.Fatal(err)
	}
	op := &Operator{Log: log}
	opNode := newTestNode(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: log.Blobs()},
		docs.ALPN: &docs.Handler{
			Store:     log.Doc(),
			BlobStore: log.Blobs(),
			Allow:     func(ns docs.NamespaceID, _ key.EndpointID) bool { return ns == log.Namespace() },
		},
	})

	// The developer serves the bytes it submits so notaries can scan them.
	file := machoWithSignature(superBlob(codeDirectory("com.example.tool", "TEAM1234", 2)))
	devStore, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	blobHash, err := devStore.Add(file)
	if err != nil {
		t.Fatal(err)
	}
	devNode := newTestNode(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: devStore},
	})

	notaryNodes := []*testNode{newTestNode(t, ctx, nil), newTestNode(t, ctx, nil)}
	witnessNode := newTestNode(t, ctx, nil)
	assessorNode := newTestNode(t, ctx, nil)

	// Every reader keeps its own replica of the log timeline and fetches
	// blobs from the operator on demand.
	newSource := func(n *testNode) (*docs.MemoryStore, tlogiroh.Source) {
		doc := docs.NewMemoryStore()
		return doc, tlogiroh.Source{
			Doc:       doc,
			Namespace: log.Namespace(),
			Author:    log.Author(),
			Get:       tlogiroh.DialBlobGetter(n.ep, opNode.addr()),
		}
	}
	witnessDoc, witnessSrc := newSource(witnessNode)
	devDoc, devSrc := newSource(devNode)
	assessorDoc, assessorSrc := newSource(assessorNode)
	replicas := []struct {
		ep    *iroh.Endpoint
		store *docs.MemoryStore
	}{{witnessNode.ep, witnessDoc}, {devNode.ep, devDoc}, {assessorNode.ep, assessorDoc}}
	resync := func() {
		for _, r := range replicas {
			_, _ = docs.Sync(ctx, r.ep, opNode.addr(), log.Namespace(), r.store, nil, docs.DefaultSyncConfig())
		}
	}

	// One witness cosigns the operator's checkpoints; the policy demands it.
	wSkey, wVkey, err := note.GenerateKey(rand.Reader, "witness.example")
	if err != nil {
		t.Fatal(err)
	}
	wSigner, err := note.NewSigner(wSkey)
	if err != nil {
		t.Fatal(err)
	}
	witness := tlogiroh.NewWitness(wSigner, testOrigin, opVerifier, witnessSrc)

	// Two independent notaries; a ticket needs both.
	devKey, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	notaries := make([]*Notary, len(notaryNodes))
	policy := Policy{
		Origin:      testOrigin,
		OperatorKey: opVkey,
		WitnessKeys: []string{wVkey},
		WitnessK:    1,
		NotaryK:     2,
	}
	for i, n := range notaryNodes {
		k, err := key.GenerateSecretKey()
		if err != nil {
			t.Fatal(err)
		}
		notaries[i] = &Notary{Key: k, Scanner: BlobScanner{}, Fetch: EndpointFetcher(n.ep)}
		policy.Notaries = append(policy.Notaries, k.Public())
	}
	if err := policy.Check(); err != nil {
		t.Fatal(err)
	}
	logPolicy, err := policy.Log()
	if err != nil {
		t.Fatal(err)
	}
	devMirror := NewMirror(tlogiroh.NewClient(logPolicy, devSrc))
	assessorMirror := NewMirror(tlogiroh.NewClient(logPolicy, assessorSrc))

	// Join the three topics of the ecosystem.
	bootstrap := []netaddr.EndpointAddr{opNode.addr()}
	cpID := tlogiroh.TopicID(testOrigin)
	submitID := SubmitTopicID(testOrigin)
	revokeID := RevokeTopicID(testOrigin)

	opCheckpoints := opNode.join(t, ctx, cpID, nil)
	opSubmit := opNode.join(t, ctx, submitID, nil)
	opRevoke := opNode.join(t, ctx, revokeID, nil)
	witnessCheckpoints := witnessNode.join(t, ctx, cpID, bootstrap)
	devCheckpoints := devNode.join(t, ctx, cpID, bootstrap)
	devSubmit := devNode.join(t, ctx, submitID, bootstrap)
	assessorCheckpoints := assessorNode.join(t, ctx, cpID, bootstrap)
	assessorRevoke := assessorNode.join(t, ctx, revokeID, bootstrap)
	notarySubmit := make([]*gossip.Topic, len(notaryNodes))
	notaryRevoke := make([]*gossip.Topic, len(notaryNodes))
	for i, n := range notaryNodes {
		notarySubmit[i] = n.join(t, ctx, submitID, bootstrap)
		notaryRevoke[i] = n.join(t, ctx, revokeID, bootstrap)
	}
	all := []*gossip.Topic{opCheckpoints, opSubmit, opRevoke, witnessCheckpoints,
		devCheckpoints, devSubmit, assessorCheckpoints, assessorRevoke}
	all = append(all, notarySubmit...)
	all = append(all, notaryRevoke...)
	for _, topic := range all {
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("topic join: %v", err)
		}
	}

	go op.Run(ctx, opSubmit, opRevoke, opCheckpoints)
	go witness.Run(ctx, witnessCheckpoints)
	for i, n := range notaries {
		go n.Run(ctx, notarySubmit[i])
	}
	go func() {
		for _, err := range devMirror.Watch(ctx, devCheckpoints) {
			_ = err
		}
	}()
	go func() {
		for _, err := range assessorMirror.Watch(ctx, assessorCheckpoints) {
			_ = err
		}
	}()
	// The assessor also caches revocations flooded on the revoke topic,
	// which reach it without waiting for a checkpoint.
	flooded := new(Revocations)
	go func() {
		for a := range Records(ctx, assessorRevoke) {
			if a.Record.Revocation != nil {
				_ = flooded.Add(*a.Record.Revocation)
			}
		}
	}()
	// Keep the doc replicas fresh and let the mirrors catch up on anything
	// a gossip announcement raced.
	go func() {
		ticker := time.NewTicker(250 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				resync()
				_ = devMirror.Sync(ctx)
				_ = assessorMirror.Sync(ctx)
			}
		}
	}()

	// The developer signs the binary and submits it to the swarm.
	id, err := ReadIdentity(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	if id.Format != FormatMachO {
		t.Fatalf("identity format = %q, want %q", id.Format, FormatMachO)
	}
	sig, err := Sign(id, devKey)
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewSubmission(id, blobHash.Bytes(), devKey)
	if err != nil {
		t.Fatal(err)
	}
	blobTicket := blobs.NewTicket(devNode.addr(), blobHash, blobs.Raw).String()
	if err := Announce(ctx, devSubmit, Record{Submission: &sub}, blobTicket); err != nil {
		t.Fatal(err)
	}

	// Wait for two allow verdicts to reach the log and the developer's
	// mirror to be able to issue a ticket.
	var ticket *Ticket
	waitFor(t, ctx, "ticket", func() bool {
		ticket, err = devMirror.Ticket(id.CDHash, policy)
		return err == nil
	})
	if len(ticket.Entries) != 3 {
		t.Fatalf("ticket has %d entries, want a submission and two verdicts", len(ticket.Entries))
	}

	// The assessor accepts it with nothing but the policy and the ticket.
	assessor := &Assessor{Policy: policy, Revocations: assessorMirror, Observed: time.Now()}
	waitFor(t, ctx, "assessor to accept the ticket", func() bool {
		return assessor.Assess(id, sig, ticket).Err() == nil
	})

	// One notary revokes. The assessor must refuse the same ticket, both
	// from the gossip flood and once the revocation lands in the log.
	if _, err := notaries[0].Revoke(ctx, notaryRevoke[0], id.CDHash, "malware"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, ctx, "flooded revocation", func() bool {
		_, ok := flooded.Revoked(id.CDHash)
		return ok
	})
	if as := (&Assessor{Policy: policy, Revocations: flooded}).Assess(id, sig, ticket); as.Err() == nil {
		t.Fatalf("assess accepted a flooded-revoked cdhash:\n%v", as)
	}
	waitFor(t, ctx, "logged revocation", func() bool {
		_, ok := assessorMirror.Revoked(id.CDHash)
		return ok
	})
	as := assessor.Assess(id, sig, ticket)
	if as.Err() == nil {
		t.Fatalf("assess accepted a revoked cdhash:\n%v", as)
	}
	t.Logf("assessment after revocation:\n%v", as)
}

// waitFor polls cond until it holds or ctx expires.
func waitFor(t *testing.T, ctx context.Context, what string, cond func() bool) {
	t.Helper()
	for {
		if cond() {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", what)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestNetworkTicketSwarm exercises the path an assessor takes when no
// ticket is stapled beside the file: it asks on the per-cdhash gossip topic
// and fetches the ticket a peer offers.
func TestNetworkTicketSwarm(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	notaries := []key.SecretKey{testKey(t, 10), testKey(t, 20)}
	e := newTestEcosystem(t, notaries, 2)
	id, _ := e.notarize(t, testKey(t, 1), notaries, 3)
	ticket, err := e.mirror.Ticket(id.CDHash, e.policy)
	if err != nil {
		t.Fatal(err)
	}

	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	holder := newTestNode(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: store},
	})
	asker := newTestNode(t, ctx, nil)
	service := NewTicketService(store, holder.addr())
	if _, err := service.Add(ticket); err != nil {
		t.Fatal(err)
	}

	topicID := TicketTopicID(id.CDHash)
	holderTopic := holder.join(t, ctx, topicID, nil)
	askerTopic := asker.join(t, ctx, topicID, []netaddr.EndpointAddr{holder.addr()})
	for _, topic := range []*gossip.Topic{holderTopic, askerTopic} {
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("topic join: %v", err)
		}
	}
	go service.Run(ctx, holderTopic)

	got, err := FetchTicket(ctx, asker.ep, askerTopic, id.CDHash)
	if err != nil {
		t.Fatal(err)
	}
	if got.CDHash != ticket.CDHash || len(got.Entries) != len(ticket.Entries) {
		t.Fatalf("fetched ticket = %+v, want the one offered", got)
	}
	missing, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if _, err := FetchTicket(missing, asker.ep, askerTopic, testIdentity(99).CDHash); err == nil {
		t.Error("FetchTicket() found a ticket nobody holds")
	}
}
