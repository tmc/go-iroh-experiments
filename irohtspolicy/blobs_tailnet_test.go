package irohtspolicy_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/tailcfg"
)

// The grant reaches the blob store through the router and blobs'
// serving code: an ALPN grant alone fetches nothing, blobs/get does.
func TestBlobStoreOverTailnet(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	alpnOnly := tailcfg.RawMessage(`{"alpns":["` + blobs.ALPN + `"]}`)
	withGet := tailcfg.RawMessage(`{"alpns":["` + blobs.ALPN + `"],"ops":["blobs/get"]}`)
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {alpnOnly}})
	ss, slc, _, _ := up(t, ctx, n, "server")
	sc, _, _, cIP := up(t, ctx, n, "client")
	waitCaps(t, ctx, slc, cIP, []tailcfg.RawMessage{alpnOnly})

	mem, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	hash, err := mem.Add([]byte("policy-gated blob"))
	if err != nil {
		t.Fatal(err)
	}
	server := newNode(t, ctx, ss, 0, blobs.ALPN)
	client := newNode(t, ctx, sc, 0)
	store := irohtspolicy.BlobStore(mem)
	r, err := server.policy.Router(server.ep, map[string]iroh.ProtocolHandler{
		blobs.ALPN: iroh.ProtocolHandlerFunc(func(ctx context.Context, conn *iroh.Conn) error {
			return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
				return conn.AcceptStream(ctx)
			}, store)
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Shutdown(context.Background())

	fetch := func() (string, error) {
		dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
		defer dcancel()
		conn, err := client.ep.Connect(dctx, server.ep.Addr(), blobs.ALPN)
		if err != nil {
			return "", err
		}
		defer conn.CloseWithError(0, "")
		s, err := conn.OpenStreamSync(dctx)
		if err != nil {
			return "", err
		}
		var buf bytes.Buffer
		err = blobs.DownloadBlob(dctx, s, hash, &buf)
		return buf.String(), err
	}
	if got, err := fetch(); err == nil {
		t.Fatalf("fetch with an ALPN grant and no blobs/get = %q; want refusal", got)
	}
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {withGet}})
	waitCaps(t, ctx, slc, cIP, []tailcfg.RawMessage{withGet})
	if got, err := fetch(); err != nil || got != "policy-gated blob" {
		t.Fatalf("fetch with blobs/get = %q, %v", got, err)
	}
}
