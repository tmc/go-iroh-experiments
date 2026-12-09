package irohtspolicy

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

// fakeAuthority answers by endpoint ID and counts its lookups.
type fakeAuthority struct {
	name     string
	verdicts map[key.EndpointID]Verdict
	down     bool

	mu sync.Mutex
	n  int
}

func (f *fakeAuthority) Name() string { return f.name }

func (f *fakeAuthority) Judge(_ context.Context, p Peer) (Verdict, error) {
	f.mu.Lock()
	f.n++
	f.mu.Unlock()
	if f.down {
		return Verdict{}, errors.New(f.name + " is down")
	}
	v, ok := f.verdicts[p.Endpoint]
	if !ok {
		return Verdict{Status: Abstain}, nil
	}
	return v, nil
}

// grantAll trusts each of as as a grant authority with no ceiling.
func grantAll(as ...Authority) []Trusted {
	var ts []Trusted
	for _, a := range as {
		ts = append(ts, Trusted{Authority: a, Mode: ModeGrant, Scope: AllRequests})
	}
	return ts
}

func grantOf(t *testing.T, values ...string) Grant {
	t.Helper()
	g, errs := Parse(capMap(values...), testCap)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return g
}

// Values are never combined across authorities: a request must be
// allowed by one value of one authority. This is mutant M5 lifted to
// authorities.
func TestNoCrossAuthorityMerge(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	a := &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: grantOf(t, `{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`)}}}
	b := &fakeAuthority{name: "b", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: grantOf(t, `{"alpns":["/iroh-bytes/4"],"ops":["blobs/get"]}`)}}}
	p := &Policy{Authorities: grantAll(a, b)}
	acc, err := p.judge(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		r    Request
		want bool
	}{
		{Request{ALPN: gossipALPN, Topic: "irc:#ops"}, true},
		{Request{ALPN: blobsALPN, Op: "blobs/get"}, true},
		{Request{ALPN: gossipALPN, Op: "blobs/get"}, false},
		{Request{ALPN: blobsALPN, Topic: "irc:#ops"}, false},
		{Request{ALPN: gossipALPN, Op: "blobs/get", Topic: "irc:#ops"}, false},
	}
	for _, tt := range tests {
		if got := acc.allows(tt.r); got != tt.want {
			t.Errorf("allows(%+v) = %v, want %v (verdicts %v)", tt.r, got, tt.want, acc)
		}
		if got := (Grant{combined: acc}).Allows(tt.r); got != tt.want {
			t.Errorf("connection grant allows(%+v) = %v, want %v", tt.r, got, tt.want)
		}
	}
}

// A Deny verdict refuses the key through every authority, whatever the
// others grant: it is how a compromised key is revoked node-wide.
func TestAuthorityDenyIsGlobal(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	grants := &fakeAuthority{name: "grants", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: grantOf(t, `{"alpns":["/iroh-gossip/1"]}`)}}}
	log := &fakeAuthority{name: "log", verdicts: map[key.EndpointID]Verdict{ep: {Status: Deny, Reason: "revoked as compromised"}}}
	p := &Policy{Authorities: grantAll(grants, log)}
	for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
		if _, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: side}, gossipALPN, nil); err == nil {
			t.Errorf("%v: a key one authority denies was admitted by another's grant", side)
		}
	}
	log.down = true
	if _, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer}, gossipALPN, nil); err != nil {
		t.Errorf("with the denying authority unavailable: %v; an unavailable authority denies nothing outside its scope", err)
	}
}

// A dialed connection is kept if some authority knows the peer, even
// with an empty grant; an accepted one needs a grant for its ALPN.
func TestKnownPeerMayBeDialed(t *testing.T) {
	known, stranger := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	a := &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{known: {Status: Allow}}}
	p := &Policy{Authorities: grantAll(a)}
	ctx := context.Background()
	if _, err := p.admit(ctx, Peer{Endpoint: known, Side: iroh.SideClient}, gossipALPN, nil); err != nil {
		t.Errorf("dialed known peer refused: %v", err)
	}
	if _, err := p.admit(ctx, Peer{Endpoint: known, Side: iroh.SideServer}, gossipALPN, nil); err == nil {
		t.Error("accepted known peer with no grant admitted")
	}
	if _, err := p.admit(ctx, Peer{Endpoint: stranger, Side: iroh.SideClient}, gossipALPN, nil); err == nil {
		t.Error("dialed peer no authority knows was kept")
	}
}

// A re-check asks a key-based authority about each connection's own
// endpoint, never another connection's from the same device.
func TestRecheckJudgesEachEndpoint(t *testing.T) {
	granted, other := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	a := &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{granted: {Status: Allow, Grant: grantOf(t, `{"alpns":["/iroh-gossip/1"]}`)}}}
	p := &Policy{Authorities: grantAll(a)}
	memo := map[string]judged{}
	ctx := context.Background()
	for _, ep := range []key.EndpointID{granted, other} {
		st := &connState{addr: alice, remote: ep, side: iroh.SideServer, alpn: gossipALPN}
		reason := p.recheckOne(st, p.lookup(ctx, st, memo))
		if want := ep == other; (reason != "") != want {
			t.Errorf("endpoint %v: close = %q, want close %v", ep == granted, reason, want)
		}
	}
	if a.n != 2 {
		t.Errorf("authority asked %d times, want once per endpoint (2)", a.n)
	}
}
