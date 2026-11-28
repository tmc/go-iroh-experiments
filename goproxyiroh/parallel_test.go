package goproxyiroh

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

func TestPeerBlobGetterChunkedAndParallel(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	// Two blob-serving peers holding the same blobs so parallel downloads
	// stripe verified ranges across both peers.
	store1, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	store2, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}

	peer1 := newPeer(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: store1},
	})
	peer2 := newPeer(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: store2},
	})
	client := newPeer(t, ctx, nil)

	getter := PeerBlobGetterWithOptions(client.ep, func() []netaddr.EndpointAddr {
		return []netaddr.EndpointAddr{peer1.addr(), peer2.addr()}
	}, PeerBlobGetterOptions{
		ParallelThreshold: 32 << 10,
		RangeSize:         16 << 10,
		Parallelism:       4,
		Retries:           1,
	})

	tests := []struct {
		name string
		size int
	}{
		{"empty", 0},
		{"single chunk", 512},
		{"medium chunked", 16<<10 + 37},
		{"large parallel", 256<<10 + 123},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			want := make([]byte, tt.size)
			for i := range want {
				want[i] = byte((i*31 + 7) & 0xff)
			}
			h1, err := store1.Add(want)
			if err != nil {
				t.Fatal(err)
			}
			h2, err := store2.Add(want)
			if err != nil {
				t.Fatal(err)
			}
			if h1 != h2 {
				t.Fatalf("hash mismatch: %v != %v", h1, h2)
			}

			got, err := getter(ctx, h1)
			if err != nil {
				t.Fatalf("getter(%s): %v", tt.name, err)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("got %d bytes, want %d bytes", len(got), len(want))
			}
		})
	}
}
