package irohtspolicy

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

func newKey(t *testing.T) key.SecretKey {
	t.Helper()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	return sk
}

// bindTest is a verifier V judging bind requests, with a clock the test
// controls.
type bindTest struct {
	t   *testing.T
	now time.Time
	p   *Policy
}

func newBindTest(t *testing.T) *bindTest {
	bt := &bindTest{t: t, now: time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)}
	bt.p = &Policy{
		WhoIs:  testWhoIs(),
		Cap:    testCap,
		Binder: &Binder{Key: newKey(t), Device: "n-verifier", now: func() time.Time { return bt.now }},
		Logf:   t.Logf,
	}
	return bt
}

func (bt *bindTest) audience() key.EndpointID { return bt.p.Binder.self() }

// request returns a bind request body: a statement signed by sk.
func (bt *bindTest) request(sk key.SecretKey, s Statement) []byte {
	b := &Binder{Key: sk}
	sg, err := b.sign(s)
	if err != nil {
		bt.t.Fatal(err)
	}
	body, err := json.Marshal(sg)
	if err != nil {
		bt.t.Fatal(err)
	}
	return body
}

func (bt *bindTest) statement(sk key.SecretKey, device string) Statement {
	return Statement{
		Endpoint: sk.Public().EndpointID().String(),
		Device:   device,
		Audience: bt.audience().String(),
		Expires:  bt.now.Add(5 * time.Minute),
	}
}

func (bt *bindTest) bind(from string, body []byte) int {
	_, status, err := bt.p.bind(context.Background(), from, bytes.NewReader(body))
	if err == nil {
		return http.StatusOK
	}
	bt.t.Logf("bind from %s: %d %v", from, status, err)
	return status
}

const aliceDevice = "n-alice@example.com"

func TestBind(t *testing.T) {
	x, other := newKey(t), newKey(t)
	tests := []struct {
		name string
		from string
		body func(bt *bindTest) []byte
		want int
	}{
		{"good", alice, func(bt *bindTest) []byte {
			return bt.request(x, bt.statement(x, aliceDevice))
		}, 200},
		{"device mismatch", alice, func(bt *bindTest) []byte {
			return bt.request(x, bt.statement(x, "n-bob@example.com"))
		}, 403},
		{"wrong audience", alice, func(bt *bindTest) []byte {
			s := bt.statement(x, aliceDevice)
			s.Audience = other.Public().EndpointID().String()
			return bt.request(x, s)
		}, 403},
		{"expired statement", alice, func(bt *bindTest) []byte {
			s := bt.statement(x, aliceDevice)
			s.Expires = bt.now.Add(-time.Second)
			return bt.request(x, s)
		}, 403},
		{"beyond the TTL cap", alice, func(bt *bindTest) []byte {
			s := bt.statement(x, aliceDevice)
			s.Expires = bt.now.Add(MaxBindTTL + time.Minute)
			return bt.request(x, s)
		}, 403},
		{"signed by another key", alice, func(bt *bindTest) []byte {
			return bt.request(other, bt.statement(x, aliceDevice))
		}, 403},
		{"tampered statement", alice, func(bt *bindTest) []byte {
			body := bt.request(x, bt.statement(x, aliceDevice))
			var sg signed
			json.Unmarshal(body, &sg)
			sg.Statement = bytes.Replace(sg.Statement, []byte(`"expires":"2026-12-08T12:05`), []byte(`"expires":"2026-12-08T12:09`), 1)
			body, _ = json.Marshal(sg)
			return body
		}, 403},
		{"unknown statement field", alice, func(bt *bindTest) []byte {
			b := &Binder{Key: x}
			data := []byte(`{"endpoint":"` + x.Public().EndpointID().String() + `","device":"` + aliceDevice + `","audience":"` + bt.audience().String() + `","expires":"2026-12-08T12:05:00Z","scope":"all"}`)
			sig := b.Key.Sign(append([]byte(signPrefix), data...))
			body, _ := json.Marshal(signed{Statement: data, Sig: sig.Ed25519()})
			return body
		}, 403},
		{"caller without grant", bob, func(bt *bindTest) []byte {
			return bt.request(x, bt.statement(x, "n-bob@example.com"))
		}, 403},
		{"unknown caller", ghost, func(bt *bindTest) []byte {
			return bt.request(x, bt.statement(x, aliceDevice))
		}, 403},
		{"shared-in caller", guest, func(bt *bindTest) []byte {
			return bt.request(x, bt.statement(x, "n-guest@other.example"))
		}, 403},
		{"garbage", alice, func(*bindTest) []byte { return []byte("{") }, 400},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bt := newBindTest(t)
			if got := bt.bind(tt.from, tt.body(bt)); got != tt.want {
				t.Fatalf("status %d, want %d", got, tt.want)
			}
		})
	}
}

func TestBindConflicts(t *testing.T) {
	bt := newBindTest(t)
	x, x2 := newKey(t), newKey(t)
	if got := bt.bind(alice, bt.request(x, bt.statement(x, aliceDevice))); got != 200 {
		t.Fatalf("first bind: %d", got)
	}
	// Renewing the same binding is fine.
	if got := bt.bind(alice, bt.request(x, bt.statement(x, aliceDevice))); got != 200 {
		t.Fatalf("renewal: %d", got)
	}
	// A second device claiming x is refused, even with x's signature.
	if got := bt.bind(svc, bt.request(x, bt.statement(x, "n-server"))); got != 409 {
		t.Fatalf("second device claiming the endpoint: %d, want 409", got)
	}
	// An untagged device keeps one endpoint.
	if got := bt.bind(alice, bt.request(x2, bt.statement(x2, aliceDevice))); got != 409 {
		t.Fatalf("second endpoint for an untagged device: %d, want 409", got)
	}
	// A tagged device may bind several.
	s1, s2 := newKey(t), newKey(t)
	for _, sk := range []key.SecretKey{s1, s2} {
		if got := bt.bind(svc, bt.request(sk, bt.statement(sk, "n-server"))); got != 200 {
			t.Fatalf("tagged device endpoint: %d", got)
		}
	}
	// Once x's binding expires, another device may claim it.
	bt.now = bt.now.Add(6 * time.Minute)
	if got := bt.bind(svc, bt.request(x, bt.statement(x, "n-server"))); got != 200 {
		t.Fatalf("claim after expiry: %d", got)
	}
}

func TestBindTTLCapped(t *testing.T) {
	bt := newBindTest(t)
	bt.p.Binder.TTL = time.Hour
	x := newKey(t)
	s := bt.statement(x, aliceDevice)
	s.Expires = bt.now.Add(30 * time.Minute)
	if got := bt.bind(alice, bt.request(x, s)); got != 403 {
		t.Fatalf("30-minute statement with TTL 1h: %d, want 403 (TTL is capped at %v)", got, MaxBindTTL)
	}
}

// An expired binding admits nothing: neither a new connection nor a
// re-check of a live one.
func TestBindingExpires(t *testing.T) {
	bt := newBindTest(t)
	x := newKey(t)
	if got := bt.bind(alice, bt.request(x, bt.statement(x, aliceDevice))); got != 200 {
		t.Fatalf("bind: %d", got)
	}
	id := x.Public().EndpointID()
	bd, err := bt.p.Binder.lookup(id)
	if err != nil {
		t.Fatalf("lookup of a live binding: %v", err)
	}
	st := &connState{addr: bd.ip.String(), alpn: gossipALPN, side: iroh.SideServer, remote: id, bound: true}
	g, _ := Parse(capMap(`{"alpns":["/iroh-gossip/1"]}`), testCap)
	st.set(irohtailnetIdentity(aliceDevice), g)
	if reason := bt.p.recheckState(context.Background(), st); reason != "" {
		t.Fatalf("recheck of a live binding closes: %s", reason)
	}

	bt.now = bt.now.Add(5*time.Minute + time.Second)
	if _, err := bt.p.Binder.lookup(id); err == nil {
		t.Fatal("expired binding refused: lookup still finds it")
	}
	if reason := bt.p.recheckState(context.Background(), st); reason == "" {
		t.Fatal("expired binding refused: recheck keeps the connection")
	}
}

func TestBindHandler(t *testing.T) {
	bt := newBindTest(t)
	h := bt.p.BindHandler()
	x := newKey(t)
	for _, tt := range []struct {
		method, path string
		header       string
		want         int
	}{
		{http.MethodPost, BindPath, "", 200},
		{http.MethodGet, BindPath, "", 405},
		{http.MethodPost, "/", "", 404},
		{http.MethodPost, BindPath, "cross-site", 403},
	} {
		r := httptest.NewRequest(tt.method, "http://100.64.0.9:7401"+tt.path, bytes.NewReader(bt.request(x, bt.statement(x, aliceDevice))))
		r.RemoteAddr = alice
		if tt.header != "" {
			r.Header.Set("Sec-Fetch-Site", tt.header)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tt.want {
			t.Errorf("%s %s (%s): %d, want %d: %s", tt.method, tt.path, tt.header, w.Code, tt.want, w.Body)
		}
	}
	off := &Policy{WhoIs: testWhoIs(), Cap: testCap}
	r := httptest.NewRequest(http.MethodPost, "http://100.64.0.9:7401"+BindPath, bytes.NewReader(bt.request(x, bt.statement(x, aliceDevice))))
	r.RemoteAddr = alice
	w := httptest.NewRecorder()
	off.BindHandler().ServeHTTP(w, r)
	if w.Code == 200 {
		t.Error("BindHandler with no Binder bound an endpoint")
	}
}

func irohtailnetIdentity(stable string) irohtailnet.Identity {
	return irohtailnet.Identity{Login: "alice@example.com", StableID: stable}
}

// roundTrip serves a request with h, as if it came from remoteAddr.
type roundTrip struct {
	h          http.Handler
	remoteAddr string
}

func (rt roundTrip) RoundTrip(r *http.Request) (*http.Response, error) {
	r.RemoteAddr = rt.remoteAddr
	w := httptest.NewRecorder()
	rt.h.ServeHTTP(w, r)
	return w.Result(), nil
}

// The -allow list (SetAllowlist) holds on both sides of a binding, as it
// did before the combiner: the verifier refuses an unlisted caller, and
// the caller refuses an unlisted verifier.
func TestBindAllowlist(t *testing.T) {
	ctx := context.Background()
	verifierAddr := netip.MustParseAddrPort(svc)
	for _, tt := range []struct {
		name                string
		callerList, verList irohtailnet.Allowlist
		want                bool
	}{
		{"both listed", irohtailnet.Allowlist{"tag:iroh-svc"}, irohtailnet.Allowlist{"alice@example.com"}, true},
		{"no lists", nil, nil, true},
		{"caller unlisted at verifier", irohtailnet.Allowlist{"tag:iroh-svc"}, irohtailnet.Allowlist{"bob@example.com"}, false},
		{"verifier unlisted at caller", irohtailnet.Allowlist{"bob@example.com"}, irohtailnet.Allowlist{"alice@example.com"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			verifier := &Policy{WhoIs: testWhoIs(), Cap: testCap, Binder: &Binder{Key: newKey(t), Device: "n-server"}, Logf: t.Logf}
			caller := &Policy{WhoIs: testWhoIs(), Cap: testCap, Binder: &Binder{Key: newKey(t), Device: aliceDevice}, Logf: t.Logf}
			if tt.verList != nil {
				verifier.SetAllowlist(tt.verList)
			}
			if tt.callerList != nil {
				caller.SetAllowlist(tt.callerList)
			}
			client := &http.Client{Transport: roundTrip{verifier.BindHandler(), alice}}
			_, err := caller.Bind(ctx, client, verifierAddr, verifier.Binder.self())
			if (err == nil) != tt.want {
				t.Fatalf("Bind = %v, want ok %v", err, tt.want)
			}
		})
	}
}
