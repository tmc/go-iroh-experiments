package grpciroh_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/grpciroh"
	"github.com/tmc/go-iroh-experiments/grpciroh/internal/greeterpb"
	"github.com/tmc/go-iroh/iroh"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

func BenchmarkUnaryIroh(b *testing.B) {
	benchmarkUnaryIroh(b, 0)
}

func BenchmarkUnaryIrohPQ(b *testing.B) {
	benchmarkUnaryIroh(b, 0, grpciroh.WithPreferPQ())
}

func BenchmarkUnaryLoopbackTCP(b *testing.B) {
	benchmarkUnaryTCP(b, 0, false)
}

func BenchmarkUnaryLoopbackTLS(b *testing.B) {
	benchmarkUnaryTCP(b, 0, true)
}

func BenchmarkUnaryPayload64KBIroh(b *testing.B) {
	benchmarkUnaryIroh(b, 64<<10)
}

func BenchmarkUnaryPayload64KBLoopbackTCP(b *testing.B) {
	benchmarkUnaryTCP(b, 64<<10, false)
}

func BenchmarkUnaryPayload64KBLoopbackTLS(b *testing.B) {
	benchmarkUnaryTCP(b, 64<<10, true)
}

func benchmarkUnaryIroh(b *testing.B, payloadSize int, extraOpts ...iroh.Option) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	srvOpts := append([]iroh.Option{
		iroh.WithALPNs(grpciroh.ALPN),
		iroh.WithBindAddr(loopbackAddr()),
	}, extraOpts...)
	serverEP, err := iroh.Bind(ctx, srvOpts...)
	if err != nil {
		b.Fatalf("bind server: %v", err)
	}
	defer serverEP.Shutdown(ctx)

	lis, err := grpciroh.Listen(serverEP)
	if err != nil {
		b.Fatalf("listen: %v", err)
	}
	defer lis.Close()

	srv := grpc.NewServer(grpc.Creds(grpciroh.NewCredentials()))
	greeterpb.RegisterGreeterServer(srv, greeterServer{})
	go srv.Serve(lis)
	defer srv.Stop()

	cliOpts := append([]iroh.Option{iroh.WithBindAddr(loopbackAddr())}, extraOpts...)
	clientEP, err := iroh.Bind(ctx, cliOpts...)
	if err != nil {
		b.Fatalf("bind client: %v", err)
	}
	defer clientEP.Shutdown(ctx)

	dialer := grpciroh.NewEndpointDialer(clientEP)
	defer dialer.Close()

	cc, err := grpc.NewClient(irohTarget(serverEP.ID(), serverEP.LocalAddr()), dialer.DialOptions()...)
	if err != nil {
		b.Fatalf("new client: %v", err)
	}
	defer cc.Close()

	runUnaryBench(b, ctx, greeterpb.NewGreeterClient(cc), payloadSize)
}

func benchmarkUnaryTCP(b *testing.B, payloadSize int, useTLS bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	lis, err := net.Listen("tcp", "[::1]:0")
	if err != nil {
		b.Fatalf("listen tcp: %v", err)
	}
	defer lis.Close()

	var srvOpts []grpc.ServerOption
	var dialOpts []grpc.DialOption
	if useTLS {
		srvTLS, cliTLS := selfSignedLoopbackTLS(b)
		srvOpts = append(srvOpts, grpc.Creds(credentials.NewTLS(srvTLS)))
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(cliTLS)))
	} else {
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
	}

	srv := grpc.NewServer(srvOpts...)
	greeterpb.RegisterGreeterServer(srv, greeterServer{})
	go srv.Serve(lis)
	defer srv.Stop()

	cc, err := grpc.NewClient(lis.Addr().String(), dialOpts...)
	if err != nil {
		b.Fatalf("new client: %v", err)
	}
	defer cc.Close()

	runUnaryBench(b, ctx, greeterpb.NewGreeterClient(cc), payloadSize)
}

func runUnaryBench(b *testing.B, ctx context.Context, client greeterpb.GreeterClient, payloadSize int) {
	name := "bench"
	if payloadSize > 0 {
		name = strings.Repeat("a", payloadSize)
		// Round-trip carries request + "hello " + response.
		b.SetBytes(int64(2 * payloadSize))
	}
	req := &greeterpb.HelloRequest{Name: name}

	// Warm up connection and HTTP/2 framing before timing.
	if _, err := client.SayHello(ctx, req); err != nil {
		b.Fatalf("warmup SayHello: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := client.SayHello(ctx, req); err != nil {
			b.Fatalf("SayHello: %v", err)
		}
	}
	b.StopTimer()
}

func selfSignedLoopbackTLS(b *testing.B) (*tls.Config, *tls.Config) {
	b.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		b.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.IPv6loopback, net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		b.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		b.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srvTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}},
	}
	cliTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    pool,
	}
	return srvTLS, cliTLS
}
