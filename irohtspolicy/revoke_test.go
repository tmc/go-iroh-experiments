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
	"tailscale.com/types/key"
)

// echoOp echoes a stream only while the connection's grant allows the
// op "echo"; otherwise it answers "denied".
func echoOp(ctx context.Context, conn *iroh.Conn) error {
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			return err
		}
		go func() {
			defer s.Close()
			b, _ := io.ReadAll(s)
			if !irohtspolicy.Allowed(ctx, "echo", "") {
				s.Write([]byte("denied"))
				return
			}
			s.Write(b)
		}()
	}
}

// revokeSetup brings up a server whose policy re-checks every recheck,
// on the timer alone, and a client connected to it on alpnA while the
// tailnet grants value to everyone.
func revokeSetup(t *testing.T, ctx context.Context, recheck time.Duration, value tailcfg.RawMessage) (*testnet, *iroh.Conn) {
	n, conn, _ := revokeSetupBus(t, ctx, recheck, false, value)
	return n, conn
}

// revokeSetupBus is revokeSetup, and with bus set the server's policy
// also re-checks on IPN bus events. It returns the client's node key.
func revokeSetupBus(t *testing.T, ctx context.Context, recheck time.Duration, bus bool, value tailcfg.RawMessage) (*testnet, *iroh.Conn, key.NodePublic) {
	t.Helper()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {value}})
	ss, slc, _, _ := up(t, ctx, n, "server")
	sc, _, cKey, cIP := up(t, ctx, n, "client")
	waitCaps(t, ctx, slc, cIP, []tailcfg.RawMessage{value})

	server := newNode(t, ctx, ss, recheck, alpnA)
	if bus {
		server.policy.Changes = irohtspolicy.BusChanges(slc)
	}
	client := newNode(t, ctx, sc, 0)
	r, err := server.policy.Router(server.ep, map[string]iroh.ProtocolHandler{alpnA: iroh.ProtocolHandlerFunc(echoOp)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Shutdown(context.Background()) })
	wctx, wcancel := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() { server.policy.Watch(wctx); close(watched) }()
	t.Cleanup(func() { wcancel(); <-watched })

	conn, err := client.ep.Connect(ctx, server.ep.Addr(), alpnA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.CloseWithError(0, "") })
	if got, err := echoOn(ctx, conn, "hi"); err != nil || got != "hi" {
		t.Fatalf("echo before revocation = %q, %v", got, err)
	}
	return n, conn, cKey
}

// Removing the grant closes a live accepted connection within Recheck,
// with no bus events.
func TestRevocation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	const recheck = 1 * time.Second
	n, conn := revokeSetup(t, ctx, recheck, `{"alpns":["`+alpnA+`"],"ops":["echo"]}`)

	start := time.Now()
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{"example.com/cap/other": {`{}`}})
	select {
	case <-conn.Context().Done():
	case <-time.After(recheck + 5*time.Second):
		t.Fatalf("connection still open %v after the grant was removed", time.Since(start))
	}
	t.Logf("closed %v after the grant was removed", time.Since(start).Round(time.Millisecond))
	_, err := echoOn(ctx, conn, "hi")
	if appErr, ok := iroh.AsApplicationError(err); !ok || appErr.Code != irohtailnet.RejectCode {
		t.Fatalf("use after revocation: %v, want close code %#x", err, irohtailnet.RejectCode)
	}
}

// Narrowing a grant, keeping the ALPN but dropping an op, reaches a
// handler already serving the connection.
func TestNarrowedGrantReachesHandler(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	const recheck = 1 * time.Second
	n, conn := revokeSetup(t, ctx, recheck, `{"alpns":["`+alpnA+`"],"ops":["echo"]}`)

	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {`{"alpns":["` + alpnA + `"]}`}})
	deadline := time.Now().Add(recheck + 5*time.Second)
	for {
		got, err := echoOn(ctx, conn, "hi")
		if err != nil {
			t.Fatalf("connection closed though its ALPN is still granted: %v", err)
		}
		if got == "denied" {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("op still allowed after the grant was narrowed: echo = %q", got)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// With BusChanges, a peer change brings the re-check forward: a grant
// removed together with a change to the peer closes the connection long
// before Recheck.
func TestBusChangesTriggersRecheck(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, conn, cKey := revokeSetupBus(t, ctx, time.Hour, true, `{"alpns":["`+alpnA+`"],"ops":["echo"]}`)

	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{"example.com/cap/other": {`{}`}})
	node := n.control.Node(cKey).Clone()
	node.Name = "client-renamed." + node.Name
	n.control.UpdateNode(node)
	select {
	case <-conn.Context().Done():
	case <-time.After(15 * time.Second):
		t.Fatal("connection still open after a peer change; the bus did not trigger a re-check")
	}
}
