package grpciroh_test

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/grpciroh"
	"github.com/tmc/go-iroh-experiments/grpciroh/internal/greeterpb"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

type inspectingGreeter struct {
	greeterpb.UnimplementedGreeterServer
	calls atomic.Int64

	mu       sync.Mutex
	lastInfo grpciroh.AuthInfo
	hasInfo  bool
}

func (g *inspectingGreeter) SayHello(ctx context.Context, req *greeterpb.HelloRequest) (*greeterpb.HelloReply, error) {
	g.calls.Add(1)
	if info, ok := grpciroh.AuthInfoFromContext(ctx); ok {
		g.mu.Lock()
		g.lastInfo = info
		g.hasInfo = true
		g.mu.Unlock()
	}
	return &greeterpb.HelloReply{Message: "hello " + req.Name}, nil
}

func (g *inspectingGreeter) LotsOfReplies(req *greeterpb.HelloRequest, stream greeterpb.Greeter_LotsOfRepliesServer) error {
	g.calls.Add(1)
	if info, ok := grpciroh.AuthInfoFromContext(stream.Context()); ok {
		g.mu.Lock()
		g.lastInfo = info
		g.hasInfo = true
		g.mu.Unlock()
	}
	return stream.Send(&greeterpb.HelloReply{Message: "hello " + req.Name})
}

func (g *inspectingGreeter) lastAuthInfo() (grpciroh.AuthInfo, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.lastInfo, g.hasInfo
}

func loopbackAddr() netip.AddrPort {
	return netip.AddrPortFrom(netip.IPv6Loopback(), 0)
}

func irohTarget(id key.EndpointID, addr netip.AddrPort) string {
	return grpciroh.Scheme + "://" + id.String() + "?addr=" + url.QueryEscape(addr.String())
}

func TestIrohSchemeResolverAndDialer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(grpciroh.ALPN),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	lis, err := grpciroh.Listen(serverEP)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	svc := &inspectingGreeter{}
	srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
	greeterpb.RegisterGreeterServer(srv, svc)
	go srv.Serve(lis)
	defer srv.Stop()

	t.Run("query_addr_hint", func(t *testing.T) {
		clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
		if err != nil {
			t.Fatalf("bind client: %v", err)
		}
		defer clientEP.Shutdown(ctx)

		dialer := grpciroh.NewEndpointDialer(clientEP)
		defer dialer.Close()

		cc, err := grpc.NewClient(irohTarget(serverEP.ID(), serverEP.LocalAddr()), dialer.DialOptions()...)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer cc.Close()

		reply, err := greeterpb.NewGreeterClient(cc).SayHello(ctx, &greeterpb.HelloRequest{Name: "scheme"})
		if err != nil {
			t.Fatalf("SayHello: %v", err)
		}
		if reply.Message != "hello scheme" {
			t.Fatalf("SayHello = %q, want hello scheme", reply.Message)
		}
		info, ok := svc.lastAuthInfo()
		if !ok || !info.PeerID.Equal(clientEP.ID()) {
			t.Fatalf("server saw peer %v (ok=%v), want %v", info.PeerID, ok, clientEP.ID())
		}
	})

	t.Run("static_lookup_bare_uri", func(t *testing.T) {
		lookup := &iroh.AddressLookupServices{}
		lookup.AddResolver(iroh.StaticLookupFromAddrs(
			netaddr.NewEndpointAddr(serverEP.ID()).WithIP(serverEP.LocalAddr()),
		))
		clientEP, err := iroh.Bind(ctx,
			iroh.WithBindAddr(loopbackAddr()),
			iroh.WithAddressLookup(lookup),
		)
		if err != nil {
			t.Fatalf("bind client: %v", err)
		}
		defer clientEP.Shutdown(ctx)

		cc, err := grpc.NewClient(
			grpciroh.Scheme+"://"+serverEP.ID().String(),
			grpciroh.EndpointDialOptions(clientEP)...,
		)
		if err != nil {
			t.Fatalf("grpc.NewClient: %v", err)
		}
		defer cc.Close()

		reply, err := greeterpb.NewGreeterClient(cc).SayHello(ctx, &greeterpb.HelloRequest{Name: "lookup"})
		if err != nil {
			t.Fatalf("SayHello: %v", err)
		}
		if reply.Message != "hello lookup" {
			t.Fatalf("SayHello = %q, want hello lookup", reply.Message)
		}
	})

	t.Run("invalid_targets", func(t *testing.T) {
		clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
		if err != nil {
			t.Fatalf("bind client: %v", err)
		}
		defer clientEP.Shutdown(ctx)

		cases := []struct {
			name   string
			target string
		}{
			{"empty_id", "iroh://"},
			{"bad_id", "iroh://not-a-valid-endpoint-id"},
			{"bad_addr_hint", "iroh://" + serverEP.ID().String() + "?addr=not-an-ip"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cc, err := grpc.NewClient(tc.target, grpciroh.EndpointDialOptions(clientEP)...)
				if err == nil {
					defer cc.Close()
					callCtx, callCancel := context.WithTimeout(ctx, 2*time.Second)
					defer callCancel()
					_, err = greeterpb.NewGreeterClient(cc).SayHello(callCtx, &greeterpb.HelloRequest{Name: "x"})
				}
				if err == nil {
					t.Fatalf("target %q unexpectedly succeeded", tc.target)
				}
			})
		}
	})
}

func TestConnectionPoolingAndReconnect(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(grpciroh.ALPN),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	lis, err := grpciroh.Listen(serverEP)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
	greeterpb.RegisterGreeterServer(srv, &inspectingGreeter{})
	go srv.Serve(lis)
	defer srv.Stop()

	clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
	if err != nil {
		t.Fatalf("bind client: %v", err)
	}
	defer clientEP.Shutdown(ctx)

	dialer := grpciroh.NewEndpointDialer(clientEP)
	defer dialer.Close()

	target := irohTarget(serverEP.ID(), serverEP.LocalAddr())
	cc1, err := grpc.NewClient(target, dialer.DialOptions()...)
	if err != nil {
		t.Fatalf("cc1: %v", err)
	}
	defer cc1.Close()

	cc2, err := grpc.NewClient(target, dialer.DialOptions()...)
	if err != nil {
		t.Fatalf("cc2: %v", err)
	}
	defer cc2.Close()

	if _, err := greeterpb.NewGreeterClient(cc1).SayHello(ctx, &greeterpb.HelloRequest{Name: "one"}); err != nil {
		t.Fatalf("cc1 SayHello: %v", err)
	}
	c1, ok := dialer.Conn(serverEP.ID())
	if !ok {
		t.Fatal("expected cached iroh.Conn after first RPC")
	}
	id1 := c1.StableID()

	// Second gRPC client sharing the same Dialer reuses the pooled *iroh.Conn.
	if _, err := greeterpb.NewGreeterClient(cc2).SayHello(ctx, &greeterpb.HelloRequest{Name: "two"}); err != nil {
		t.Fatalf("cc2 SayHello: %v", err)
	}
	c1Again, ok := dialer.Conn(serverEP.ID())
	if !ok || c1Again.StableID() != id1 {
		t.Fatalf("expected pooled connection StableID %d, got %d (ok=%v)", id1, c1Again.StableID(), ok)
	}

	// Simulate a dropped QUIC connection.
	c1.Close()

	// Subsequent RPC with WaitForReady reconnects transparently over a fresh *iroh.Conn.
	var reply *greeterpb.HelloReply
	deadline := time.Now().Add(5 * time.Second)
	for {
		reply, err = greeterpb.NewGreeterClient(cc1).SayHello(ctx, &greeterpb.HelloRequest{Name: "reconnected"}, grpc.WaitForReady(true))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("SayHello after drop: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}
	if reply.Message != "hello reconnected" {
		t.Fatalf("SayHello = %q, want hello reconnected", reply.Message)
	}
	c2, ok := dialer.Conn(serverEP.ID())
	if !ok || c2.StableID() == id1 {
		t.Fatalf("expected new iroh.Conn after drop, still have StableID %d", id1)
	}
}

func TestPeerIDAuthAndAllowlistInterceptors(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(grpciroh.ALPN),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	allowedEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
	if err != nil {
		t.Fatalf("bind allowed: %v", err)
	}
	defer allowedEP.Shutdown(ctx)

	deniedEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
	if err != nil {
		t.Fatalf("bind denied: %v", err)
	}
	defer deniedEP.Shutdown(ctx)

	lis, err := serverEP.ListenStreams()
	if err != nil {
		t.Fatalf("ListenStreams: %v", err)
	}
	defer lis.Close()

	svc := &inspectingGreeter{}
	srv := grpc.NewServer(
		grpc.Creds(grpciroh.NewCredentials()),
		grpc.UnaryInterceptor(grpciroh.UnaryAllowlistInterceptor(allowedEP.ID())),
		grpc.StreamInterceptor(grpciroh.StreamAllowlistInterceptor(allowedEP.ID())),
	)
	greeterpb.RegisterGreeterServer(srv, svc)
	go srv.Serve(lis)
	defer srv.Stop()

	target := irohTarget(serverEP.ID(), serverEP.LocalAddr())

	// Allowed peer succeeds on unary and streaming RPCs.
	allowedDialer := grpciroh.NewEndpointDialer(allowedEP)
	defer allowedDialer.Close()
	allowedCC, err := grpc.NewClient(target, allowedDialer.DialOptions()...)
	if err != nil {
		t.Fatalf("allowed client: %v", err)
	}
	defer allowedCC.Close()

	gc := greeterpb.NewGreeterClient(allowedCC)
	if _, err := gc.SayHello(ctx, &greeterpb.HelloRequest{Name: "ok"}); err != nil {
		t.Fatalf("allowed SayHello: %v", err)
	}
	info, ok := svc.lastAuthInfo()
	if !ok || !info.PeerID.Equal(allowedEP.ID()) {
		t.Fatalf("PeerIDFromContext = %v (ok=%v), want %v", info.PeerID, ok, allowedEP.ID())
	}
	stream, err := gc.LotsOfReplies(ctx, &greeterpb.HelloRequest{Name: "ok"})
	if err != nil {
		t.Fatalf("allowed LotsOfReplies: %v", err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatalf("allowed stream Recv: %v", err)
	}

	// Denied peer receives PermissionDenied on both unary and streaming RPCs.
	deniedDialer := grpciroh.NewEndpointDialer(deniedEP)
	defer deniedDialer.Close()
	deniedCC, err := grpc.NewClient(target, deniedDialer.DialOptions()...)
	if err != nil {
		t.Fatalf("denied client: %v", err)
	}
	defer deniedCC.Close()

	deniedGC := greeterpb.NewGreeterClient(deniedCC)
	if _, err := deniedGC.SayHello(ctx, &greeterpb.HelloRequest{Name: "nope"}); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("denied unary err = %v, want PermissionDenied", err)
	}
	dStream, err := deniedGC.LotsOfReplies(ctx, &greeterpb.HelloRequest{Name: "nope"})
	if err == nil {
		_, err = dStream.Recv()
	}
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("denied stream err = %v, want PermissionDenied", err)
	}
}

func TestCredentialsRejectNonIrohConn(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	creds := grpciroh.NewCredentials()
	if _, _, err := creds.ClientHandshake(context.Background(), "example", c1); err == nil {
		t.Fatal("ClientHandshake unexpectedly accepted non-iroh net.Conn")
	}
	if _, _, err := creds.ServerHandshake(c2); err == nil {
		t.Fatal("ServerHandshake unexpectedly accepted non-iroh net.Conn")
	}

	// Table-driven PeerIDFromContext edge cases.
	sk, _ := key.GenerateSecretKey()
	validID := sk.Public().EndpointID()
	cases := []struct {
		name   string
		ctx    context.Context
		wantOK bool
	}{
		{"empty_ctx", context.Background(), false},
		{"nil_auth_info", peer.NewContext(context.Background(), &peer.Peer{}), false},
		{"zero_id", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: grpciroh.AuthInfo{}}), false},
		{"valid_value", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: grpciroh.AuthInfo{PeerID: validID}}), true},
		{"valid_ptr", peer.NewContext(context.Background(), &peer.Peer{AuthInfo: &grpciroh.AuthInfo{PeerID: validID}}), true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, ok := grpciroh.PeerIDFromContext(tc.ctx)
			if ok != tc.wantOK {
				t.Fatalf("PeerIDFromContext ok = %v, want %v", ok, tc.wantOK)
			}
			if tc.wantOK && !id.Equal(validID) {
				t.Fatalf("PeerIDFromContext = %v, want %v", id, validID)
			}
		})
	}
}

func TestPreHandshakeACL(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	t.Run("endpoint_hook_allowlist", func(t *testing.T) {
		allowedEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
		if err != nil {
			t.Fatalf("bind allowed: %v", err)
		}
		defer allowedEP.Shutdown(ctx)

		deniedEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
		if err != nil {
			t.Fatalf("bind denied: %v", err)
		}
		defer deniedEP.Shutdown(ctx)

		serverEP, err := iroh.Bind(ctx,
			iroh.WithALPNs(grpciroh.ALPN),
			iroh.WithBindAddr(loopbackAddr()),
			grpciroh.WithAllowlist(allowedEP.ID()),
		)
		if err != nil {
			t.Fatalf("bind server: %v", err)
		}
		defer serverEP.Shutdown(ctx)

		lis, err := grpciroh.Listen(serverEP)
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer lis.Close()

		svc := &inspectingGreeter{}
		srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
		greeterpb.RegisterGreeterServer(srv, svc)
		go srv.Serve(lis)
		defer srv.Stop()

		// Unauthorized peer is rejected at handshake; gRPC handler is never invoked.
		deniedCtx, deniedCancel := context.WithTimeout(ctx, 3*time.Second)
		defer deniedCancel()
		deniedDialer := grpciroh.NewEndpointDialer(deniedEP)
		defer deniedDialer.Close()
		deniedCC, err := grpc.NewClient(irohTarget(serverEP.ID(), serverEP.LocalAddr()), deniedDialer.DialOptions()...)
		if err != nil {
			t.Fatalf("denied client: %v", err)
		}
		defer deniedCC.Close()

		if _, err := greeterpb.NewGreeterClient(deniedCC).SayHello(deniedCtx, &greeterpb.HelloRequest{Name: "intruder"}); err == nil {
			t.Fatal("unauthorized peer unexpectedly completed RPC")
		}
		if got := svc.calls.Load(); got != 0 {
			t.Fatalf("gRPC handler invoked %d times for unauthorized peer, want 0", got)
		}

		// Allowed peer succeeds.
		allowedDialer := grpciroh.NewEndpointDialer(allowedEP)
		defer allowedDialer.Close()
		allowedCC, err := grpc.NewClient(irohTarget(serverEP.ID(), serverEP.LocalAddr()), allowedDialer.DialOptions()...)
		if err != nil {
			t.Fatalf("allowed client: %v", err)
		}
		defer allowedCC.Close()

		reply, err := greeterpb.NewGreeterClient(allowedCC).SayHello(ctx, &greeterpb.HelloRequest{Name: "trusted"})
		if err != nil {
			t.Fatalf("allowed SayHello: %v", err)
		}
		if reply.Message != "hello trusted" {
			t.Fatalf("SayHello = %q, want hello trusted", reply.Message)
		}
	})

	t.Run("incoming_addr_filter", func(t *testing.T) {
		serverEP, err := iroh.Bind(ctx,
			iroh.WithALPNs(grpciroh.ALPN),
			iroh.WithBindAddr(loopbackAddr()),
		)
		if err != nil {
			t.Fatalf("bind server: %v", err)
		}
		defer serverEP.Shutdown(ctx)

		var rejected atomic.Int64
		lis, err := grpciroh.Listen(serverEP, grpciroh.WithIncomingFilter(grpciroh.IncomingAddrFilter(func(net.Addr) bool {
			rejected.Add(1)
			return false
		})))
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		defer lis.Close()

		svc := &inspectingGreeter{}
		srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
		greeterpb.RegisterGreeterServer(srv, svc)
		go srv.Serve(lis)
		defer srv.Stop()

		clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
		if err != nil {
			t.Fatalf("bind client: %v", err)
		}
		defer clientEP.Shutdown(ctx)

		callCtx, callCancel := context.WithTimeout(ctx, 2*time.Second)
		defer callCancel()
		_, err = clientEP.Connect(callCtx, netaddr.NewEndpointAddr(serverEP.ID()).WithIP(serverEP.LocalAddr()), grpciroh.ALPN)
		if err == nil {
			t.Fatal("expected pre-handshake filter to reject connection")
		}
		if rejected.Load() == 0 {
			t.Fatal("expected IncomingAddrFilter to be consulted")
		}
		if svc.calls.Load() != 0 {
			t.Fatalf("gRPC handler invoked %d times despite pre-handshake rejection", svc.calls.Load())
		}
	})
}

func TestPreferPQKeyExchange(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(grpciroh.ALPN),
		grpciroh.WithPreferPQ(),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	lis, err := grpciroh.Listen(serverEP)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	svc := &inspectingGreeter{}
	srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
	greeterpb.RegisterGreeterServer(srv, svc)
	go srv.Serve(lis)
	defer srv.Stop()

	clientEP, err := iroh.Bind(ctx,
		grpciroh.WithPreferPQ(),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind client: %v", err)
	}
	defer clientEP.Shutdown(ctx)

	dialer := grpciroh.NewEndpointDialer(clientEP)
	defer dialer.Close()

	cc, err := grpc.NewClient(irohTarget(serverEP.ID(), serverEP.LocalAddr()), dialer.DialOptions()...)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer cc.Close()

	reply, err := greeterpb.NewGreeterClient(cc).SayHello(ctx, &greeterpb.HelloRequest{Name: "pq"})
	if err != nil {
		t.Fatalf("SayHello: %v", err)
	}
	if reply.Message != "hello pq" {
		t.Fatalf("SayHello = %q, want hello pq", reply.Message)
	}

	conn, ok := dialer.Conn(serverEP.ID())
	if !ok {
		t.Fatal("expected cached connection")
	}
	if group := conn.KeyExchangeGroup(); !strings.Contains(group, "MLKEM") {
		t.Fatalf("client KeyExchangeGroup = %q, want X25519MLKEM768", group)
	}
	info, ok := svc.lastAuthInfo()
	if !ok || !strings.Contains(info.KeyExchangeGroup, "MLKEM") {
		t.Fatalf("server AuthInfo.KeyExchangeGroup = %q (ok=%v), want X25519MLKEM768", info.KeyExchangeGroup, ok)
	}
}

func Test0RTTSessionResumption(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(grpciroh.ALPN),
		iroh.WithBindAddr(loopbackAddr()),
	)
	if err != nil {
		t.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	lis, err := grpciroh.Listen(serverEP, grpciroh.WithListen0RTT())
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	svc := &inspectingGreeter{}
	srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
	greeterpb.RegisterGreeterServer(srv, svc)
	go srv.Serve(lis)
	defer srv.Stop()

	clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(loopbackAddr()))
	if err != nil {
		t.Fatalf("bind client: %v", err)
	}
	defer clientEP.Shutdown(ctx)

	dialer := grpciroh.NewEndpointDialer(clientEP, grpciroh.With0RTT())
	defer dialer.Close()

	target := irohTarget(serverEP.ID(), serverEP.LocalAddr())
	cc, err := grpc.NewClient(target, dialer.DialOptions()...)
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer cc.Close()

	gc := greeterpb.NewGreeterClient(cc)

	// Cold cache: first RPC establishes a 1-RTT session and populates the
	// endpoint's TLS 1.3 SessionCache with a resumption ticket.
	if _, err := gc.SayHello(ctx, &greeterpb.HelloRequest{Name: "cold"}); err != nil {
		t.Fatalf("cold SayHello: %v", err)
	}
	c1, ok := dialer.Conn(serverEP.ID())
	if !ok {
		t.Fatal("expected cached connection after cold RPC")
	}
	if c1.Used0RTT() {
		t.Fatal("cold connection unexpectedly reported Used0RTT=true")
	}
	id1 := c1.StableID()

	// Allow NewSessionTicket to arrive before dropping the connection.
	time.Sleep(100 * time.Millisecond)
	c1.Close()

	// Warm cache: reconnect resumes via ConnectEarly + Into0RTT.
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err = gc.SayHello(ctx, &greeterpb.HelloRequest{Name: "warm"}, grpc.WaitForReady(true))
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("warm SayHello: %v", err)
		}
		time.Sleep(25 * time.Millisecond)
	}

	c2, ok := dialer.Conn(serverEP.ID())
	if !ok || c2.StableID() == id1 {
		t.Fatalf("expected resumed connection distinct from StableID %d", id1)
	}
	select {
	case <-c2.HandshakeComplete():
	case <-ctx.Done():
		t.Fatalf("warm handshake did not complete: %v", ctx.Err())
	}
	if !c2.Used0RTT() {
		t.Fatal("warm resumed connection reported Used0RTT=false")
	}
	info, ok := svc.lastAuthInfo()
	if !ok || !info.PeerID.Equal(clientEP.ID()) {
		t.Fatalf("server PeerID after 0-RTT resume = %v (ok=%v), want %v", info.PeerID, ok, clientEP.ID())
	}
	if !info.Used0RTT {
		t.Fatal("server AuthInfo.Used0RTT = false after 0-RTT resume, want true")
	}
}
