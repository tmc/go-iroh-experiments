package irohtspolicy_test

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
)

// ipNode is a tsnet device whose iroh endpoint is on loopback IP, not on
// the tailnet: mode B's data path, with no relay.
type ipNode struct {
	ts     *tsnet.Server
	ep     *iroh.Endpoint
	policy *irohtspolicy.Policy
}

func newIPNode(t *testing.T, ctx context.Context, s *tsnet.Server, modeB bool, alpns ...string) *ipNode {
	t.Helper()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p := &irohtspolicy.Policy{WhoIs: lc, Cap: irohCap, Logf: t.Logf}
	n := &ipNode{ts: s, policy: p}
	if modeB {
		p.Binder = &irohtspolicy.Binder{Key: sk, Device: string(st.Self.ID), Addr: func() netaddr.EndpointAddr { return n.ep.Addr() }}
	}
	opts := []iroh.Option{
		iroh.WithSecretKey(sk),
		iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
		iroh.WithoutRelayTransports(),
		iroh.WithoutNetReport(),
		iroh.WithHooks(p),
	}
	if len(alpns) > 0 {
		opts = append(opts, iroh.WithALPNs(alpns...))
	}
	n.ep, err = iroh.Bind(ctx, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { n.ep.Shutdown(context.Background()) })
	return n
}

// serveBind serves n's bind endpoint on its tailnet address and returns
// that address.
func serveBind(t *testing.T, n *ipNode) netip.AddrPort {
	t.Helper()
	ln, err := n.ts.Listen("tcp", fmt.Sprintf(":%d", irohtailnet.DefaultIDPort))
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: n.policy.BindHandler()}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	ip4, _ := n.ts.TailscaleIPs()
	return netip.AddrPortFrom(ip4, irohtailnet.DefaultIDPort)
}

func TestModeB(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	value := tailcfg.RawMessage(`{"alpns":["` + alpnA + `"]}`)
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {value}})
	sv, vlc, _, _ := up(t, ctx, n, "verifier")
	sx, _, _, xIP := up(t, ctx, n, "peer")
	waitCaps(t, ctx, vlc, xIP, []tailcfg.RawMessage{value})

	v := newIPNode(t, ctx, sv, true, alpnA)
	x := newIPNode(t, ctx, sx, true)
	r, err := v.policy.Router(v.ep, map[string]iroh.ProtocolHandler{alpnA: iroh.ProtocolHandlerFunc(echo)})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Shutdown(context.Background())
	bindAddr := serveBind(t, v)

	t.Run("unbound endpoint refused", func(t *testing.T) {
		plain, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
			iroh.WithoutRelayTransports(), iroh.WithoutNetReport())
		if err != nil {
			t.Fatal(err)
		}
		defer plain.Shutdown(context.Background())
		got, err := echoOnce(ctx, plain, v.ep, alpnA, "let me in")
		if appErr, ok := iroh.AsApplicationError(err); !ok || appErr.Code != irohtailnet.RejectCode {
			t.Fatalf("unbound endpoint: echo = %q, %v; want close code %#x", got, err, irohtailnet.RejectCode)
		}
	})

	t.Run("bound endpoint admitted over IP", func(t *testing.T) {
		addr, err := x.policy.Bind(ctx, sx.HTTPClient(), bindAddr, v.ep.ID())
		if err != nil {
			t.Fatal(err)
		}
		if len(addr.IPAddrs()) == 0 {
			t.Fatalf("bind reply gave no IP address: %v", addr)
		}
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		defer dcancel()
		conn, err := x.ep.Connect(dctx, addr, alpnA)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.CloseWithError(0, "")
		if _, ok := irohtailnet.Source(conn.Paths()); ok {
			t.Fatal("connection has a tailnet path; mode B was not exercised")
		}
		if got, err := echoOn(dctx, conn, "over the internet path"); err != nil || got != "over the internet path" {
			t.Fatalf("echo = %q, %v", got, err)
		}
	})

	t.Run("bind refused for an endpoint the caller does not hold", func(t *testing.T) {
		// Another device holding a copy of x's key cannot bind x while
		// x's binding to its own device lives.
		sy, _, _, _ := up(t, ctx, n, "stranger")
		y := newIPNode(t, ctx, sy, true)
		y.policy.Binder.Key = x.policy.Binder.Key // y holds x's stolen key
		if _, err := y.policy.Bind(ctx, sy.HTTPClient(), bindAddr, v.ep.ID()); err == nil {
			t.Fatal("a second device bound an endpoint already bound to another")
		}
	})
}

// Without a Binder, a connection with no tailnet path is refused even
// from a device the policy grants.
func TestModeBOff(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {`{"alpns":["` + alpnA + `"]}`}})
	sv, _, _, _ := up(t, ctx, n, "verifier")
	v := newIPNode(t, ctx, sv, false, alpnA)
	r, err := v.policy.Router(v.ep, map[string]iroh.ProtocolHandler{alpnA: iroh.ProtocolHandlerFunc(echo)})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Shutdown(context.Background())
	plain, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.MustParseAddrPort("127.0.0.1:0")),
		iroh.WithoutRelayTransports(), iroh.WithoutNetReport())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Shutdown(context.Background())
	got, err := echoOnce(ctx, plain, v.ep, alpnA, "hi")
	if appErr, ok := iroh.AsApplicationError(err); !ok || appErr.Code != irohtailnet.RejectCode {
		t.Fatalf("echo = %q, %v; want close code %#x", got, err, irohtailnet.RejectCode)
	}
}
