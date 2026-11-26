package sortitioniroh

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sync"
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

// netNode is one in-process iroh endpoint with gossip registered, plus any
// extra protocol handlers.
type netNode struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func newNetNode(t *testing.T, ctx context.Context, sk key.SecretKey, extra map[string]iroh.ProtocolHandler) *netNode {
	t.Helper()
	ep, err := iroh.Bind(ctx, iroh.WithSecretKey(sk), iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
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

func noteKey(t *testing.T, name string) (note.Signer, note.Verifier, string) {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := note.NewVerifier(vkey)
	if err != nil {
		t.Fatal(err)
	}
	return signer, verifier, vkey
}

// peer is one participant in the network test: an endpoint, a node reading the
// roster from its own replica of the authority's doc, and the log identity it
// would cosign checkpoints with.
type peer struct {
	name     string
	secret   key.SecretKey
	net      *netNode
	replica  *docs.MemoryStore
	src      Source
	node     *Node
	signer   note.Signer
	verifier note.Verifier
}

func (p *peer) id() NodeID { return NewNodeID(p.secret.Public().EndpointID()) }

// TestNetworkEpoch runs one epoch over real loopback endpoints: an authority
// serving the roster doc and six more members, all publishing VRF outputs on a
// gossip topic, finalizing the same transcript, drawing the same committee, and
// then using that committee as the witness set of the tlogiroh log that records
// the epoch. Finally the epoch is recomputed from the log alone.
func TestNetworkEpoch(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()

	const beaconID = "net-beacon"
	logSigner, logVerifier, logKey := noteKey(t, LogOrigin(beaconID))
	authoritySecret := testKey("net-authority")
	authority, err := NewAuthority(authoritySecret, beaconID, logSigner, logKey)
	if err != nil {
		t.Fatal(err)
	}

	// The audit log's first checkpoint is the epoch's anchor: the members
	// cannot predict it, so withholding an output cannot steer the seed.
	if _, err := authority.Log().Append(ctx, []byte("sortitioniroh/genesis/v1")); err != nil {
		t.Fatal(err)
	}
	genesis, err := authority.Log().Publish(ctx)
	if err != nil {
		t.Fatal(err)
	}
	anchor := Digest(sha256.Sum256(genesis))

	// The authority serves the roster doc and its record blobs; it is also a
	// roster member, because whoever finalizes a transcript must be one.
	authorityNet := newNetNode(t, ctx, authoritySecret, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: authority.Blobs()},
		docs.ALPN: &docs.Handler{
			Store:     authority.Doc(),
			BlobStore: authority.Blobs(),
			Allow: func(namespace docs.NamespaceID, _ key.EndpointID) bool {
				return namespace == authority.Namespace() || namespace == authority.Log().Namespace()
			},
		},
	})

	peers := []*peer{{name: "authority", secret: authoritySecret, net: authorityNet}}
	for i := range 6 {
		name := fmt.Sprintf("member-%d", i)
		peers = append(peers, &peer{name: name, secret: testKey("net-" + name)})
	}
	for _, p := range peers {
		if _, err := authority.Enroll(p.id(), 1); err != nil {
			t.Fatal(err)
		}
		p.signer, p.verifier, _ = noteKey(t, p.name+".witness")
	}
	roster, err := authority.Roster()
	if err != nil {
		t.Fatal(err)
	}

	// Every member reads the roster from its own replica of the authority's
	// doc, fetching the record blobs from the authority over iroh. The
	// authority reads its own stores directly.
	peers[0].src = authority.Source()
	for _, p := range peers {
		if p.net == nil {
			p.net = newNetNode(t, ctx, p.secret, nil)
		}
		if p.src == nil {
			p.replica = docs.NewMemoryStore()
			p.src = DocSource{
				Doc:       p.replica,
				Namespace: authority.Namespace(),
				Author:    authority.Author(),
				Authority: authority.ID(),
				Get:       tlogiroh.DialBlobGetter(p.net.ep, authorityNet.addr()),
			}
		}
		p.node = NewNode(p.net.ep, p.net.gossip, p.src)
		t.Cleanup(func() { _ = p.node.Close() })
	}
	resync := func() {
		t.Helper()
		for _, p := range peers {
			if p.replica == nil {
				continue
			}
			if _, err := docs.Sync(ctx, p.net.ep, authorityNet.addr(), authority.Namespace(), p.replica, nil, docs.DefaultSyncConfig()); err != nil {
				t.Fatalf("%s: docs sync: %v", p.name, err)
			}
		}
	}
	resync()
	for _, p := range peers {
		got, err := p.src.Roster(ctx)
		if err != nil {
			t.Fatalf("%s: read roster: %v", p.name, err)
		}
		if got.Digest() != roster.Digest() {
			t.Fatalf("%s: roster digest %s, want %s", p.name, got.Digest(), roster.Digest())
		}
	}

	// Join the beacon topic. Each peer bootstraps from the peers already in,
	// so the overlay is not a star around the authority.
	for i, p := range peers {
		var bootstrap []netaddr.EndpointAddr
		for _, earlier := range peers[:i] {
			bootstrap = append(bootstrap, earlier.net.addr())
		}
		if err := p.node.Join(ctx, beaconID, bootstrap); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range peers {
		topic, err := p.node.Topic(ctx, beaconID)
		if err != nil {
			t.Fatal(err)
		}
		if err := topic.Joined(ctx); err != nil {
			t.Fatalf("%s: join topic: %v", p.name, err)
		}
	}

	// Open the epoch and let every peer read its header from the doc.
	header, err := authority.OpenEpoch(time.Now().Add(15*time.Second), anchor)
	if err != nil {
		t.Fatal(err)
	}
	resync()
	for _, p := range peers {
		got, err := p.src.Epoch(ctx, header.Epoch)
		if err != nil {
			t.Fatalf("%s: read epoch header: %v", p.name, err)
		}
		if string(got.Canonical()) != string(header.Canonical()) {
			t.Fatalf("%s: epoch header differs from the authority's", p.name)
		}
	}

	// The authority and four members publish; one member withholds; one
	// equivocates with two differently timed outputs.
	withholder, equivocator := peers[5], peers[6]
	for _, p := range peers {
		if p == withholder || p == equivocator {
			continue
		}
		if err := p.node.Participate(ctx, header); err != nil {
			t.Fatalf("%s: participate: %v", p.name, err)
		}
	}
	for _, publishedAt := range []uint64{1, 2} {
		out, err := equivocator.node.Output(header)
		if err != nil {
			t.Fatal(err)
		}
		out.PublishedAt = publishedAt
		out.Signature = sign(equivocator.secret, out.SigningBytes())
		if err := equivocator.node.publish(ctx, beaconID, envelope(envMemberOutput, out.Canonical())); err != nil {
			t.Fatal(err)
		}
	}

	// Every peer collects until the deadline and finalizes independently.
	transcripts := make([]Transcript, len(peers))
	var wg sync.WaitGroup
	for i, p := range peers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			transcript, err := p.node.Collect(ctx, header)
			if err != nil {
				t.Errorf("%s: collect: %v", p.name, err)
				return
			}
			transcripts[i] = transcript
		}()
	}
	wg.Wait()
	if t.Failed() {
		t.FailNow()
	}

	// Each peer signs its own transcript, so the transcripts differ in their
	// finalizer and signature; everything the epoch means is the same.
	want := transcripts[0]
	for i, got := range transcripts {
		if got.EpochDigest() != want.EpochDigest() {
			for j, tr := range transcripts {
				var summary []string
				for _, m := range tr.Members {
					summary = append(summary, fmt.Sprintf("%s=%s", m.NodeID[:4], m.Status))
				}
				t.Logf("%s: %v", peers[j].name, summary)
			}
			t.Fatalf("%s finalized epoch %s, %s finalized %s", peers[i].name, got.EpochDigest(), peers[0].name, want.EpochDigest())
		}
		if got.Finalizer != peers[i].id() {
			t.Fatalf("%s finalized a transcript naming %s", peers[i].name, got.Finalizer[:8])
		}
	}
	// Peers announce their transcripts, so each hears the others agree.
	agreed := peers[0].node.Agreement(header.Epoch)
	for deadline := time.Now().Add(10 * time.Second); len(agreed) < len(peers) && time.Now().Before(deadline); {
		time.Sleep(100 * time.Millisecond)
		agreed = peers[0].node.Agreement(header.Epoch)
	}
	if len(agreed) != len(peers) {
		t.Fatalf("the authority heard %d of %d transcripts", len(agreed), len(peers))
	}
	for node, digest := range agreed {
		if digest != want.EpochDigest() {
			t.Fatalf("%s announced epoch digest %s, want %s", node[:8], digest, want.EpochDigest())
		}
	}
	if want.Version != Version2 || want.Anchor != anchor {
		t.Fatalf("transcript version %d anchor %s, want version 2 anchored to the checkpoint", want.Version, want.Anchor)
	}
	status := make(map[NodeID]MemberStatus, len(want.Members))
	for _, m := range want.Members {
		status[m.NodeID] = m.Status
	}
	if got := status[withholder.id()]; got != Withheld {
		t.Errorf("withholding member status = %q, want %q", got, Withheld)
	}
	if got := status[equivocator.id()]; got != Equivocated {
		t.Errorf("equivocating member status = %q, want %q", got, Equivocated)
	}
	published := 0
	for _, m := range want.Members {
		if m.Status == Published {
			published++
		}
	}
	if published != 5 {
		t.Fatalf("%d members published, want 5", published)
	}

	// Every peer draws the same committee.
	committee, err := peers[0].node.Committee(want, "witness", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range peers[1:] {
		got, err := p.node.Committee(transcripts[slices.Index(peers, p)], "witness", 3, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(got.Selected, committee.Selected) {
			t.Fatalf("%s drew %v, %s drew %v", p.name, got.Selected, peers[0].name, committee.Selected)
		}
	}

	// Record the epoch in the audit log and republish.
	request, _, err := Request(want, "witness", 3, nil)
	if err != nil {
		t.Fatal(err)
	}
	outputs := peers[0].node.Evidence(header.Epoch)
	if err := authority.Record(ctx, want, outputs, []Selection{{Request: request, Result: committee}}); err != nil {
		t.Fatal(err)
	}

	// The drawn committee is the log's witness set: only its members'
	// cosignatures count toward the policy threshold.
	byNode := make(map[NodeID]*peer, len(peers))
	witnessKeys := make(map[key.EndpointID]note.Verifier, len(peers))
	for _, p := range peers {
		byNode[p.id()] = p
		witnessKeys[p.secret.Public().EndpointID()] = p.verifier
	}
	policy, err := WitnessPolicy(want, committee, LogOrigin(beaconID), logVerifier, witnessKeys, 2)
	if err != nil {
		t.Fatal(err)
	}
	checkpoint := authority.Log().SignedCheckpoint()
	if _, err := policy.Open(checkpoint); !errors.Is(err, tlogiroh.ErrWitnessThreshold) {
		t.Fatalf("policy accepted an uncosigned checkpoint: %v", err)
	}
	cosigned := checkpoint
	for _, node := range committee.Selected {
		w := tlogiroh.NewWitness(byNode[node].signer, LogOrigin(beaconID), logVerifier, authority.Log().Source())
		if cosigned, err = w.Cosign(ctx, cosigned); err != nil {
			t.Fatalf("%s: cosign: %v", byNode[node].name, err)
		}
	}
	if _, err := policy.Open(cosigned); err != nil {
		t.Fatalf("policy rejected a checkpoint the committee cosigned: %v", err)
	}

	// A checkpoint cosigned only by members the beacon did not choose does not
	// satisfy the same policy.
	outsiders := checkpoint
	for _, p := range peers {
		if slices.Contains(committee.Selected, p.id()) {
			continue
		}
		w := tlogiroh.NewWitness(p.signer, LogOrigin(beaconID), logVerifier, authority.Log().Source())
		if outsiders, err = w.Cosign(ctx, outsiders); err != nil {
			t.Fatalf("%s: cosign: %v", p.name, err)
		}
	}
	if _, err := policy.Open(outsiders); !errors.Is(err, tlogiroh.ErrWitnessThreshold) {
		t.Fatalf("policy accepted a checkpoint cosigned only by non-members: %v", err)
	}

	// The epoch recomputes from the log alone.
	auditPolicy, err := tlogiroh.NewPolicy(LogOrigin(beaconID), logVerifier, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	client := tlogiroh.NewClient(auditPolicy, authority.Log().Source())
	head, err := client.Sync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var entries [][]byte
	for i := range head.Tree.N {
		entry, err := client.Entry(ctx, i)
		if err != nil {
			t.Fatalf("read log entry %d: %v", i, err)
		}
		entries = append(entries, entry)
	}
	epoch, err := Audit(roster, header.Epoch, entries)
	if err != nil {
		t.Fatalf("audit: %v", err)
	}
	if epoch.Transcript.Digest() != want.Digest() {
		t.Fatalf("audited transcript %s, want %s", epoch.Transcript.Digest(), want.Digest())
	}
	if len(epoch.Selections) != 1 || !slices.Equal(epoch.Selections[0].Result.Selected, committee.Selected) {
		t.Fatalf("audited selections %v, want the drawn committee %v", epoch.Selections, committee.Selected)
	}
}
