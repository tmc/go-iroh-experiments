package goproxyiroh

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/module"
)

// BenchmarkGatewayCacheHit measures warm local cache hit throughput and
// latency through Gateway.ServeHTTP.
func BenchmarkGatewayCacheHit(b *testing.B) {
	ctx := context.Background()
	node, err := NewSwarm()
	if err != nil {
		b.Fatal(err)
	}
	mv := module.Version{Path: "example.com/bench", Version: "v1.0.0"}
	zipData := bytes.Repeat([]byte("module-zip-payload-"), 16*1024) // ~304 KiB
	if _, err := node.Publish(ctx, mv, Files{
		Info: []byte(`{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`),
		Mod:  []byte("module example.com/bench\n\ngo 1.26\n"),
		Zip:  zipData,
	}); err != nil {
		b.Fatal(err)
	}
	gw := &Gateway{Node: node}

	cases := []struct {
		name string
		path string
		size int64
	}{
		{"mod", "/example.com/bench/@v/v1.0.0.mod", int64(len("module example.com/bench\n\ngo 1.26\n"))},
		{"zip_304KiB", "/example.com/bench/@v/v1.0.0.zip", int64(len(zipData))},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			b.SetBytes(tc.size)
			b.ResetTimer()
			for range b.N {
				w := httptest.NewRecorder()
				gw.ServeHTTP(w, req)
				if w.Code != http.StatusOK {
					b.Fatalf("status = %d, want 200", w.Code)
				}
			}
		})
	}
}

// BenchmarkPeerBlobGetterWarmP2P measures warm P2P verified blob fetch
// throughput and latency over real loopback QUIC connections using
// PeerBlobGetter (chunked for small blobs, parallel ranges for large zips).
func BenchmarkPeerBlobGetterWarmP2P(b *testing.B) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	store, err := blobs.NewMemStore()
	if err != nil {
		b.Fatal(err)
	}
	serverEP, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		b.Fatal(err)
	}
	router, err := iroh.NewRouter(serverEP, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: store},
	}, nil)
	if err != nil {
		_ = serverEP.Shutdown(ctx)
		b.Fatal(err)
	}
	b.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = router.Shutdown(sctx)
		_ = serverEP.Shutdown(sctx)
	})

	clientEP, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		_ = clientEP.Shutdown(sctx)
	})

	serverAddr := netaddr.NewEndpointAddr(serverEP.ID()).WithIP(serverEP.LocalAddr())
	getter := PeerBlobGetter(clientEP, func() []netaddr.EndpointAddr {
		return []netaddr.EndpointAddr{serverAddr}
	})

	cases := []struct {
		name string
		size int
	}{
		{"small_512B", 512},
		{"zip_512KiB", 512 << 10},
	}
	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			payload := make([]byte, tc.size)
			for i := range payload {
				payload[i] = byte(i)
			}
			hash, err := store.Add(payload)
			if err != nil {
				b.Fatal(err)
			}
			// Warm the QUIC connection before timing.
			if got, err := getter(ctx, hash); err != nil || len(got) != tc.size {
				b.Fatalf("warmup: len=%d err=%v", len(got), err)
			}
			b.SetBytes(int64(tc.size))
			b.ResetTimer()
			for range b.N {
				got, err := getter(ctx, hash)
				if err != nil {
					b.Fatal(err)
				}
				if len(got) != tc.size {
					b.Fatalf("got %d bytes, want %d", len(got), tc.size)
				}
			}
		})
	}
}
