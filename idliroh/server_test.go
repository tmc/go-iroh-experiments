package idliroh_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/idliroh"
	"github.com/tmc/go-iroh-experiments/idliroh/proto"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

func newTestClient(t *testing.T) (context.Context, *proto.Client) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)

	serverEP, err := iroh.Bind(ctx,
		iroh.WithALPNs(proto.ALPN),
		iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)),
	)
	if err != nil {
		t.Fatalf("bind server endpoint: %v", err)
	}
	t.Cleanup(func() { _ = serverEP.Shutdown(context.Background()) })

	store := idliroh.NewStore()
	router, err := iroh.NewRouter(serverEP, map[string]iroh.ProtocolHandler{
		proto.ALPN: proto.NewProtocol(store),
	}, nil)
	if err != nil {
		t.Fatalf("new router: %v", err)
	}
	t.Cleanup(func() { _ = router.Shutdown(context.Background()) })

	clientEP, err := iroh.Bind(ctx,
		iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)),
	)
	if err != nil {
		t.Fatalf("bind client endpoint: %v", err)
	}
	t.Cleanup(func() { _ = clientEP.Shutdown(context.Background()) })

	addr := netaddr.NewEndpointAddr(serverEP.ID()).WithIP(serverEP.LocalAddr())
	client, err := proto.Dial(ctx, clientEP, addr)
	if err != nil {
		t.Fatalf("dial %s: %v", proto.ALPN, err)
	}
	t.Cleanup(func() { _ = client.Close() })

	return ctx, client
}

func TestUnaryPutGet(t *testing.T) {
	ctx, client := newTestClient(t)

	missing, err := client.Get(ctx, &proto.GetRequest{Key: "hello"})
	if err != nil {
		t.Fatalf("Get missing: %v", err)
	}
	if missing.Entry != nil {
		t.Fatalf("Get missing = %+v, want nil", missing.Entry)
	}

	putResp, err := client.Put(ctx, &proto.PutRequest{Key: "hello", Value: []byte("world")})
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if putResp.Version != 1 {
		t.Fatalf("Put version = %d, want 1", putResp.Version)
	}

	got, err := client.Get(ctx, &proto.GetRequest{Key: "hello"})
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if got.Entry == nil {
		t.Fatal("Get entry = nil, want non-nil")
	}
	if got.Entry.Key != "hello" || !bytes.Equal(got.Entry.Value, []byte("world")) || got.Entry.Version != 1 {
		t.Fatalf("Get entry = %+v, want {hello world 1}", got.Entry)
	}
}

func TestHandlerErrorStreamReset(t *testing.T) {
	ctx, client := newTestClient(t)

	_, err := client.Put(ctx, &proto.PutRequest{Key: "", Value: []byte("nope")})
	if err == nil {
		t.Fatal("Put empty key = nil error, want stream reset")
	}
	se, ok := iroh.AsStreamError(err)
	if !ok {
		t.Fatalf("Put empty key error = %T (%v), want *iroh.StreamError", err, err)
	}
	if !se.Remote || se.Code != proto.ResetHandlerError {
		t.Fatalf("Put empty key stream error = {Remote:%v Code:%d}, want {Remote:true Code:%d}", se.Remote, se.Code, proto.ResetHandlerError)
	}
}

func TestServerStreamWatch(t *testing.T) {
	ctx, client := newTestClient(t)

	if _, err := client.Put(ctx, &proto.PutRequest{Key: "app/b", Value: []byte("2")}); err != nil {
		t.Fatalf("seed app/b: %v", err)
	}
	if _, err := client.Put(ctx, &proto.PutRequest{Key: "other/x", Value: []byte("ignored")}); err != nil {
		t.Fatalf("seed other/x: %v", err)
	}
	if _, err := client.Put(ctx, &proto.PutRequest{Key: "app/a", Value: []byte("1")}); err != nil {
		t.Fatalf("seed app/a: %v", err)
	}

	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()

	stream, err := client.Watch(watchCtx, &proto.WatchRequest{Prefix: "app/"})
	if err != nil {
		t.Fatalf("Watch: %v", err)
	}
	defer stream.Close()

	// Snapshot arrives sorted by key.
	ev1, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv snapshot 1: %v", err)
	}
	ev2, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv snapshot 2: %v", err)
	}
	if ev1.Kind != proto.EventKindPut || ev1.Entry.Key != "app/a" || !bytes.Equal(ev1.Entry.Value, []byte("1")) {
		t.Fatalf("snapshot 1 = %+v, want Put app/a=1", ev1)
	}
	if ev2.Kind != proto.EventKindPut || ev2.Entry.Key != "app/b" || !bytes.Equal(ev2.Entry.Value, []byte("2")) {
		t.Fatalf("snapshot 2 = %+v, want Put app/b=2", ev2)
	}

	// Non-matching key should not be delivered; matching live put should arrive.
	if _, err := client.Put(ctx, &proto.PutRequest{Key: "other/y", Value: []byte("skip")}); err != nil {
		t.Fatalf("put other/y: %v", err)
	}
	if _, err := client.Put(ctx, &proto.PutRequest{Key: "app/c", Value: []byte("3")}); err != nil {
		t.Fatalf("put app/c: %v", err)
	}

	ev3, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv live: %v", err)
	}
	if ev3.Kind != proto.EventKindPut || ev3.Entry.Key != "app/c" || !bytes.Equal(ev3.Entry.Value, []byte("3")) {
		t.Fatalf("live event = %+v, want Put app/c=3", ev3)
	}

	cancelWatch()
	if _, err := stream.Recv(); err == nil {
		t.Fatal("Recv after cancel = nil error, want error")
	}
}

func TestClientStreamBatchPut(t *testing.T) {
	ctx, client := newTestClient(t)

	// 0 items.
	empty, err := client.BatchPut(ctx)
	if err != nil {
		t.Fatalf("BatchPut empty: %v", err)
	}
	emptyResp, err := empty.CloseAndRecv()
	if err != nil {
		t.Fatalf("BatchPut empty CloseAndRecv: %v", err)
	}
	if emptyResp.Count != 0 || emptyResp.LatestVersion != 0 {
		t.Fatalf("BatchPut empty = %+v, want {0 0}", emptyResp)
	}

	// 3 items.
	stream, err := client.BatchPut(ctx)
	if err != nil {
		t.Fatalf("BatchPut 3: %v", err)
	}
	items := []proto.PutRequest{
		{Key: "k1", Value: []byte("v1")},
		{Key: "k2", Value: []byte("v2")},
		{Key: "k3", Value: []byte("v3")},
	}
	for i := range items {
		if err := stream.Send(&items[i]); err != nil {
			t.Fatalf("Send %d: %v", i, err)
		}
	}
	resp, err := stream.CloseAndRecv()
	if err != nil {
		t.Fatalf("BatchPut 3 CloseAndRecv: %v", err)
	}
	if resp.Count != 3 || resp.LatestVersion != 3 {
		t.Fatalf("BatchPut 3 = %+v, want {3 3}", resp)
	}

	got, err := client.Get(ctx, &proto.GetRequest{Key: "k2"})
	if err != nil {
		t.Fatalf("Get k2: %v", err)
	}
	if got.Entry == nil || !bytes.Equal(got.Entry.Value, []byte("v2")) || got.Entry.Version != 2 {
		t.Fatalf("Get k2 = %+v, want v2 version 2", got.Entry)
	}
}

func TestBidiStreamSync(t *testing.T) {
	ctx, client := newTestClient(t)

	stream, err := client.Sync(ctx)
	if err != nil {
		t.Fatalf("Sync: %v", err)
	}
	defer stream.Close()

	// Get missing key.
	if err := stream.Send(&proto.SyncRequest{Key: "alpha"}); err != nil {
		t.Fatalf("Send get missing: %v", err)
	}
	resp1, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv get missing: %v", err)
	}
	if resp1.Entry != nil {
		t.Fatalf("Sync get missing = %+v, want nil", resp1.Entry)
	}

	// Put key over the same bidi stream.
	val := []byte("one")
	if err := stream.Send(&proto.SyncRequest{Key: "alpha", Value: &val}); err != nil {
		t.Fatalf("Send put: %v", err)
	}
	resp2, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv put: %v", err)
	}
	if resp2.Entry == nil || resp2.Entry.Key != "alpha" || !bytes.Equal(resp2.Entry.Value, val) || resp2.Entry.Version != 1 {
		t.Fatalf("Sync put = %+v, want alpha=one v1", resp2.Entry)
	}

	// Read it back over the same bidi stream.
	if err := stream.Send(&proto.SyncRequest{Key: "alpha"}); err != nil {
		t.Fatalf("Send get present: %v", err)
	}
	resp3, err := stream.Recv()
	if err != nil {
		t.Fatalf("Recv get present: %v", err)
	}
	if resp3.Entry == nil || !bytes.Equal(resp3.Entry.Value, val) || resp3.Entry.Version != 1 {
		t.Fatalf("Sync get present = %+v, want alpha=one v1", resp3.Entry)
	}

	if err := stream.CloseSend(); err != nil {
		t.Fatalf("CloseSend: %v", err)
	}
	if _, err := stream.Recv(); !errors.Is(err, io.EOF) {
		t.Fatalf("Recv after CloseSend = %v, want io.EOF", err)
	}
}
