package irohtspolicy

import (
	"context"
	"errors"
	"testing"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/irpc"
)

// grantCtx returns a context like the one Policy.Router gives a handler
// for a connection on alpn whose peer holds values.
func grantCtx(alpn string, values ...string) context.Context {
	g, _ := Parse(capMap(values...), testCap)
	st := &connState{alpn: alpn}
	st.set(irohtailnet.Identity{Login: "alice@example.com"}, g)
	return context.WithValue(context.Background(), ctxKey{}, st)
}

func TestBlobStore(t *testing.T) {
	mem, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	h, err := mem.Add([]byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	s := BlobStore(mem)
	tests := []struct {
		name string
		ctx  context.Context
		want bool
	}{
		{"granted", grantCtx(blobsALPN, `{"alpns":["/iroh-bytes/4"],"ops":["blobs/get"]}`), true},
		{"alpn without op is denied", grantCtx(blobsALPN, `{"alpns":["/iroh-bytes/4"]}`), false},
		{"op on another alpn is denied", grantCtx(blobsALPN, `{"alpns":["/iroh-gossip/1"],"ops":["blobs/get"]}`), false},
		{"no connection is denied", context.Background(), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := s.Open(tt.ctx, h)
			if got := err == nil; got != tt.want {
				t.Fatalf("Open = %v, want allowed=%v", err, tt.want)
			}
			if err != nil && !errors.Is(err, ErrNotAllowed) {
				t.Fatalf("Open = %v, want ErrNotAllowed", err)
			}
			if _, err := blobs.Status(tt.ctx, s, h); (err == nil) != tt.want {
				t.Fatalf("Status = %v, want allowed=%v", err, tt.want)
			}
		})
	}
}

type kvReq struct{ Op, Key string }

func TestIRPCHandle(t *testing.T) {
	ran := false
	h := IRPCHandle(func(r kvReq) string { return "kv/" + r.Op },
		func(context.Context, kvReq, *irpc.Responder[string]) error { ran = true; return nil })
	ctx := grantCtx("kv/1", `{"alpns":["kv/1"],"ops":["kv/get"]}`)
	if err := h(ctx, kvReq{Op: "get"}, nil); err != nil || !ran {
		t.Fatalf("granted op: err %v, ran %v", err, ran)
	}
	ran = false
	if err := h(ctx, kvReq{Op: "put"}, nil); !errors.Is(err, ErrNotAllowed) || ran {
		t.Fatalf("op not granted: err %v, ran %v", err, ran)
	}
	if err := h(context.Background(), kvReq{Op: "get"}, nil); !errors.Is(err, ErrNotAllowed) || ran {
		t.Fatalf("no connection: err %v, ran %v", err, ran)
	}
}
