package tailnettest_test

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh-experiments/irohtspolicy/tailnettest"
	"tailscale.com/tailcfg"
)

const testCap tailcfg.PeerCapability = "example.com/cap/iroh"

const (
	gossipOps   = `{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`
	gossipAny   = `{"alpns":["/iroh-gossip/1"]}`
	blobsGet    = `{"alpns":["/iroh-bytes/4"],"ops":["blobs/get"]}`
	gossipALPN  = "/iroh-gossip/1"
	blobsALPN   = "/iroh-bytes/4"
	opsTopic    = "irc:#ops"
	devTopic    = "irc:#dev"
	tagService  = "tag:iroh-svc"
	waitTimeout = 3 * time.Minute
)

// checks says, for each request, whether policy on at allows from.
type check struct {
	req  irohtspolicy.Request
	want bool
}

func expect(t *testing.T, ctx context.Context, at, from *tailnettest.Node, checks ...check) {
	t.Helper()
	p := &irohtspolicy.Policy{WhoIs: at.Local, Cap: testCap}
	addr := netip.AddrPortFrom(from.IP, 7400).String()
	for _, c := range checks {
		_, err := p.CheckRequest(ctx, addr, c.req)
		if got := err == nil; got != c.want {
			t.Errorf("%s judging %s for %+v: allowed=%v (err %v), want %v", at.Name, from.Name, c.req, got, err, c.want)
		}
	}
}

// scenarios runs the scenarios every kind of Net supports.
func scenarios(t *testing.T, net *tailnettest.Net) {
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	defer cancel()
	srv := net.Node(ctx, "srv", tagService)
	alice := net.Node(ctx, "alice")
	bob := net.Node(ctx, "bob")

	if !slices.Contains(srv.Tags, tagService) {
		t.Fatalf("srv tags %v", srv.Tags)
	}

	t.Run("pair grant", func(t *testing.T) {
		must(t, net.SetGrants(ctx, tailnettest.Grant{Src: alice, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{gossipOps}}))
		must(t, net.WaitCaps(ctx, srv, alice, testCap, gossipOps))
		must(t, net.WaitCaps(ctx, srv, bob, testCap))
		expect(t, ctx, srv, alice,
			check{irohtspolicy.Request{ALPN: gossipALPN, Topic: opsTopic}, true},
			check{irohtspolicy.Request{ALPN: gossipALPN, Topic: devTopic}, false},
			check{irohtspolicy.Request{ALPN: blobsALPN, Op: irohtspolicy.OpBlobsGet}, false})
		expect(t, ctx, srv, bob, check{irohtspolicy.Request{ALPN: gossipALPN, Topic: opsTopic}, false})
		// Grants are one-way: alice holds nothing from srv.
		expect(t, ctx, alice, srv, check{irohtspolicy.Request{ALPN: gossipALPN, Topic: opsTopic}, false})
	})

	t.Run("change grant", func(t *testing.T) {
		must(t, net.SetGrants(ctx, tailnettest.Grant{Src: alice, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{blobsGet}}))
		must(t, net.WaitCaps(ctx, srv, alice, testCap, blobsGet))
		expect(t, ctx, srv, alice,
			check{irohtspolicy.Request{ALPN: gossipALPN, Topic: opsTopic}, false},
			check{irohtspolicy.Request{ALPN: blobsALPN, Op: irohtspolicy.OpBlobsGet}, true})
	})

	// The source is named by tag, which headscale resolves.
	t.Run("tagged source", func(t *testing.T) {
		other := net.Node(ctx, "svc2", tagService)
		must(t, net.SetGrants(ctx,
			tailnettest.Grant{Src: alice, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{blobsGet}},
			tailnettest.Grant{SrcTag: tagService, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{gossipAny}}))
		must(t, net.WaitCaps(ctx, srv, other, testCap, gossipAny))
		// A value with no topics allows the ALPN alone, never a topic.
		expect(t, ctx, srv, other,
			check{irohtspolicy.Request{ALPN: gossipALPN}, true},
			check{irohtspolicy.Request{ALPN: gossipALPN, Topic: devTopic}, false})
		id, err := (&irohtspolicy.Policy{WhoIs: srv.Local, Cap: testCap}).Check(ctx, netip.AddrPortFrom(other.IP, 7400).String())
		if err != nil || !slices.Contains(id.Tags, tagService) {
			t.Errorf("srv sees svc2 as %+v (err %v), want tagged %s", id, err, tagService)
		}
	})

	t.Run("add node", func(t *testing.T) {
		carol := net.Node(ctx, "carol")
		must(t, net.SetGrants(ctx,
			tailnettest.Grant{Src: alice, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{blobsGet}},
			tailnettest.Grant{Src: carol, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{gossipOps}}))
		must(t, net.WaitCaps(ctx, srv, carol, testCap, gossipOps))
		expect(t, ctx, srv, carol, check{irohtspolicy.Request{ALPN: gossipALPN, Topic: opsTopic}, true})
	})

	t.Run("revoke", func(t *testing.T) {
		must(t, net.SetGrants(ctx))
		must(t, net.WaitCaps(ctx, srv, alice, testCap))
		expect(t, ctx, srv, alice, check{irohtspolicy.Request{ALPN: blobsALPN, Op: irohtspolicy.OpBlobsGet}, false})
	})
}

func TestInProcess(t *testing.T) {
	scenarios(t, tailnettest.New(t))
}

// A device shared in from another tailnet is refused even with a grant,
// unless its login is on Policy.SharedIn.
func TestInProcessSharedIn(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), waitTimeout)
	defer cancel()
	net := tailnettest.New(t)
	srv := net.Node(ctx, "srv")
	guest := net.Node(ctx, "guest")
	must(t, net.SetGrants(ctx, tailnettest.Grant{Src: guest, Dst: srv, Cap: testCap, Values: []tailcfg.RawMessage{gossipAny}}))
	must(t, net.WaitCaps(ctx, srv, guest, testCap, gossipAny))
	expect(t, ctx, srv, guest, check{irohtspolicy.Request{ALPN: gossipALPN}, true})

	must(t, net.ShareIn(guest))
	p := &irohtspolicy.Policy{WhoIs: srv.Local, Cap: testCap}
	addr := netip.AddrPortFrom(guest.IP, 7400).String()
	deadline := time.Now().Add(30 * time.Second)
	for {
		id, err := p.CheckRequest(ctx, addr, irohtspolicy.Request{ALPN: gossipALPN})
		if err != nil && id.Shared {
			t.Logf("refused: %v", err)
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("shared-in guest: identity %+v, err %v; want refused as shared", id, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func TestHeadscale(t *testing.T) {
	scenarios(t, tailnettest.NewHeadscale(t))
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
