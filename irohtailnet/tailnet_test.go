package irohtailnet_test

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tsnet"
)

const alpn = "irohtailnet/test/1"

// peer is a tsnet device with an iroh endpoint on its tailnet transport.
type peer struct {
	ts *tsnet.Server
	ep *iroh.Endpoint
}

func newPeer(t *testing.T, ctx context.Context, s *tsnet.Server, allow irohtailnet.Allowlist, opts ...iroh.Option) *peer {
	t.Helper()
	tr, err := irohtailnet.Listen(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	admit := &irohtailnet.Admit{WhoIs: lc, Allow: allow, Logf: t.Logf}
	ep, err := iroh.Bind(ctx, append(irohtailnet.Options(tr, admit), opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ep.Shutdown(context.Background()); tr.Close() })
	return &peer{ts: s, ep: ep}
}

func TestTailnetOnly(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)

	sa, err := n.node(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	sb, err := n.node(ctx, "b")
	if err != nil {
		t.Fatal(err)
	}
	la, err := login(ctx, sa)
	if err != nil {
		t.Fatal(err)
	}
	lb, err := login(ctx, sb)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("a is %s, b is %s", la, lb)

	b := newPeer(t, ctx, sb, irohtailnet.Allowlist{la}, iroh.WithALPNs(alpn))
	a := newPeer(t, ctx, sa, irohtailnet.Allowlist{lb})

	// The server advertises only tailnet custom addresses, and binds nothing
	// on the host.
	checkTailnetOnly(t, b.ep)
	checkTailnetOnly(t, a.ep)

	go serveEcho(ctx, b.ep)

	t.Run("tailnet peer echoes", func(t *testing.T) {
		got, err := echoOnce(ctx, a.ep, b.ep.Addr(), "hello over the tailnet")
		if err != nil {
			t.Fatal(err)
		}
		if got != "hello over the tailnet" {
			t.Fatalf("echo = %q", got)
		}
	})

	t.Run("plain endpoint cannot connect", func(t *testing.T) {
		plain, err := iroh.Bind(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer plain.Shutdown(context.Background())
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		defer dcancel()
		// Hand the plain endpoint the server's ID with every address we can
		// think of: what it advertises, and its tailnet ip:port as a direct
		// UDP address. Neither carries a datagram to it.
		ip := netaddr.IPAddr{Addr: tailnetAddrOf(t, b.ep)}
		target := b.ep.Addr().WithAddrs(ip)
		if c, err := plain.Connect(dctx, target, alpn); err == nil {
			c.CloseWithError(0, "")
			t.Fatal("a plain iroh endpoint reached the tailnet-only endpoint")
		}
	})

	t.Run("unlisted tailnet peer is refused", func(t *testing.T) {
		sc, err := n.node(ctx, "c")
		if err != nil {
			t.Fatal(err)
		}
		c := newPeer(t, ctx, sc, irohtailnet.Allowlist{lb})
		got, err := echoOnce(ctx, c.ep, b.ep.Addr(), "let me in")
		if err == nil {
			t.Fatalf("unlisted peer got an echo: %q", got)
		}
	})
}

// checkTailnetOnly fails unless ep has no host socket, no relay, no
// net_report, and advertises only tailnet custom addresses.
func checkTailnetOnly(t *testing.T, ep *iroh.Endpoint) {
	t.Helper()
	if ap := ep.LocalAddr(); ap.IsValid() {
		t.Errorf("endpoint bound a host socket at %v", ap)
	}
	addr := ep.Addr()
	if ips := addr.IPAddrs(); len(ips) != 0 {
		t.Errorf("endpoint advertises IP addresses %v", ips)
	}
	if urls := addr.RelayURLs(); len(urls) != 0 {
		t.Errorf("endpoint advertises relays %v", urls)
	}
	all := addr.Addrs()
	if len(all) == 0 {
		t.Error("endpoint advertises no address at all")
	}
	for _, a := range all {
		ca, ok := a.(netaddr.CustomAddr)
		if !ok {
			t.Errorf("endpoint advertises non-custom address %v", a)
			continue
		}
		ap, ok := irohtailnet.Decode(ca)
		if !ok || !irohtailnet.IsTailnetAddr(ap.Addr()) {
			t.Errorf("endpoint advertises %v, which is not a tailnet address", a)
		}
	}
	octx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := ep.Online(octx); !errors.Is(err, iroh.ErrNoRelay) {
		t.Errorf("Online = %v, want ErrNoRelay: relays are configured", err)
	}
	if _, ok := ep.NetReport(); ok {
		t.Error("endpoint ran a net_report")
	}
}

func tailnetAddrOf(t *testing.T, ep *iroh.Endpoint) netip.AddrPort {
	t.Helper()
	for _, a := range ep.Addr().Addrs() {
		if ca, ok := a.(netaddr.CustomAddr); ok {
			if ap, ok := irohtailnet.Decode(ca); ok {
				return ap
			}
		}
	}
	t.Fatal("no tailnet address")
	return netip.AddrPort{}
}

func serveEcho(ctx context.Context, ep *iroh.Endpoint) {
	for {
		conn, err := ep.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func() {
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			b, _ := io.ReadAll(s)
			s.Write(b)
			s.Close()
		}()
	}
}

func echoOnce(ctx context.Context, ep *iroh.Endpoint, to netaddr.EndpointAddr, msg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := ep.Connect(ctx, to, alpn)
	if err != nil {
		return "", err
	}
	defer conn.CloseWithError(0, "")
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return "", err
	}
	if _, err := s.Write([]byte(msg)); err != nil {
		return "", err
	}
	if err := s.CloseWrite(); err != nil {
		return "", err
	}
	b, err := io.ReadAll(s)
	return string(b), err
}
