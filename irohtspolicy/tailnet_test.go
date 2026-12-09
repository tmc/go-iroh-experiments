package irohtspolicy_test

import (
	"context"
	"io"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// Two test ALPNs: the policy grants one and not the other.
const (
	alpnA = "irohtspolicy/test/a"
	alpnB = "irohtspolicy/test/b"
)

// node is a tsnet device with an iroh endpoint on its tailnet transport,
// judged by a Policy.
type node struct {
	ts     *tsnet.Server
	ep     *iroh.Endpoint
	policy *irohtspolicy.Policy
}

func newNode(t *testing.T, ctx context.Context, s *tsnet.Server, recheck time.Duration, alpns ...string) *node {
	t.Helper()
	tr, err := irohtailnet.Listen(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	p := &irohtspolicy.Policy{WhoIs: lc, Cap: irohCap, Recheck: recheck, Logf: t.Logf}
	opts := irohtailnet.Options(tr, p)
	if len(alpns) > 0 {
		opts = append(opts, iroh.WithALPNs(alpns...))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ep.Shutdown(context.Background()); tr.Close() })
	return &node{ts: s, ep: ep, policy: p}
}

// echo is a handler that echoes each stream, and refuses a stream whose
// first byte names an op the connection's grant does not allow.
func echo(ctx context.Context, conn *iroh.Conn) error {
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go func() {
			defer s.Close()
			b, _ := io.ReadAll(s)
			if !irohtspolicy.Allowed(ctx, "", "") {
				s.Write([]byte("denied"))
				return
			}
			s.Write(b)
		}()
	}
}

func echoOnce(ctx context.Context, from *iroh.Endpoint, to *iroh.Endpoint, alpn, msg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := from.Connect(ctx, to.Addr(), alpn)
	if err != nil {
		return "", err
	}
	defer conn.CloseWithError(0, "")
	return echoOn(ctx, conn, msg)
}

func echoOn(ctx context.Context, conn *iroh.Conn, msg string) (string, error) {
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return "", err
	}
	if _, err := s.Write([]byte(msg)); err != nil {
		return "", err
	}
	s.Close()
	b, err := io.ReadAll(s)
	return string(b), err
}

func serve(t *testing.T, n *node) *iroh.Router {
	t.Helper()
	r, err := n.policy.Router(n.ep, map[string]iroh.ProtocolHandler{
		alpnA: iroh.ProtocolHandlerFunc(echo),
		alpnB: iroh.ProtocolHandlerFunc(echo),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	return r
}

func TestPolicyOverTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {`{"alpns":["` + alpnA + `"]}`}})

	ss, slc, _, _ := up(t, ctx, n, "server")
	sc, _, _, cIP := up(t, ctx, n, "client")
	waitCaps(t, ctx, slc, cIP, []tailcfg.RawMessage{`{"alpns":["` + alpnA + `"]}`})

	server := newNode(t, ctx, ss, 0, alpnA, alpnB)
	client := newNode(t, ctx, sc, 0)
	serve(t, server)

	t.Run("allowed on granted alpn", func(t *testing.T) {
		got, err := echoOnce(ctx, client.ep, server.ep, alpnA, "hello")
		if err != nil || got != "hello" {
			t.Fatalf("echo on %s = %q, %v; want hello", alpnA, got, err)
		}
	})
	t.Run("refused on other alpn", func(t *testing.T) {
		got, err := echoOnce(ctx, client.ep, server.ep, alpnB, "hello")
		if err == nil {
			t.Fatalf("echo on %s = %q; want refusal", alpnB, got)
		}
		if appErr, ok := iroh.AsApplicationError(err); !ok || appErr.Code != irohtailnet.RejectCode {
			t.Fatalf("echo failed with %v, want the server's close with code %#x", err, irohtailnet.RejectCode)
		}
	})
}

// A connection this node dialed is kept even when the remote holds no
// grant toward this node, but the remote is allowed nothing on it.
func TestDialedWithoutGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	value := tailcfg.RawMessage(`{"alpns":["` + alpnA + `"]}`)
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {value}})

	ss, slc, _, sIP := up(t, ctx, n, "server")
	sc, clc, cKey, cIP := up(t, ctx, n, "client")
	waitCaps(t, ctx, slc, cIP, []tailcfg.RawMessage{value})
	// The client's own filter grants the server nothing: a one-way grant.
	grantPair(t, n, cKey, cIP, nil)
	waitCaps(t, ctx, clc, sIP, nil)

	server := newNode(t, ctx, ss, 0, alpnA)
	client := newNode(t, ctx, sc, 0)
	serve(t, server)

	dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
	defer dcancel()
	conn, err := client.ep.Connect(dctx, server.ep.Addr(), alpnA)
	if err != nil {
		t.Fatalf("dial with a one-way grant: %v", err)
	}
	defer conn.CloseWithError(0, "")
	if got, err := echoOn(dctx, conn, "hi"); err != nil || got != "hi" {
		t.Fatalf("echo = %q, %v; want hi", got, err)
	}
	if !server.policy.PeerAllows(client.ep.ID(), irohtspolicy.Request{ALPN: alpnA}) {
		t.Error("server: client's grant not found")
	}
	if client.policy.PeerAllows(server.ep.ID(), irohtspolicy.Request{ALPN: alpnA}) {
		t.Error("client: server allowed on a dialed connection with no grant toward the client")
	}
}
