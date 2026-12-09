package irohtspolicy_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"slices"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/types/key"
)

const irohCap tailcfg.PeerCapability = "example.com/cap/iroh"

// pairFilter returns a full packet filter for one destination: every
// source may reach every port, and src alone holds caps toward it. It
// replaces the destination's whole filter, so it carries the allow-all
// rule testcontrol would otherwise send.
func pairFilter(src netip.Addr, caps tailcfg.PeerCapMap) []tailcfg.FilterRule {
	rules := slices.Clone(tailcfg.FilterAllowAll)
	if caps != nil {
		rules = append(rules, tailcfg.FilterRule{
			SrcIPs: []string{src.String()},
			CapGrant: []tailcfg.CapGrant{{
				Dsts:   []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()},
				CapMap: caps,
			}},
		})
	}
	return rules
}

// grantPair sends dst a raw map response whose packet filter gives src
// caps toward dst, and nobody else anything. After it, testcontrol sends
// dst no automatic map responses.
func grantPair(t *testing.T, n *testnet, dst key.NodePublic, src netip.Addr, caps tailcfg.PeerCapMap) {
	t.Helper()
	if !n.control.AddRawMapResponse(dst, &tailcfg.MapResponse{PacketFilter: pairFilter(src, caps)}) {
		t.Fatal("AddRawMapResponse: destination not connected")
	}
}

// waitCaps polls lc's WhoIs for src until its CapMap for irohCap is want
// (nil means absent), or fails after 15 seconds.
func waitCaps(t *testing.T, ctx context.Context, lc *local.Client, src netip.Addr, want []tailcfg.RawMessage) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	var got []tailcfg.RawMessage
	for time.Now().Before(deadline) {
		r, err := lc.WhoIs(ctx, src.String())
		if err == nil {
			got = compact(r.CapMap[irohCap])
			if slices.Equal(got, want) {
				return
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("WhoIs(%v).CapMap[%s] = %q, want %q", src, irohCap, got, want)
}

// compact strips the whitespace WhoIs's indented JSON adds to each value.
func compact(vs []tailcfg.RawMessage) []tailcfg.RawMessage {
	var out []tailcfg.RawMessage
	for _, v := range vs {
		var b bytes.Buffer
		if err := json.Compact(&b, []byte(v)); err != nil {
			out = append(out, v)
			continue
		}
		out = append(out, tailcfg.RawMessage(b.String()))
	}
	return out
}

func up(t *testing.T, ctx context.Context, n *testnet, name string, tags ...string) (*tsnet.Server, *local.Client, key.NodePublic, netip.Addr) {
	t.Helper()
	s, err := n.node(ctx, name, tags...)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	k, ip, err := self(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	return s, lc, k, ip
}

// TestRawMapResponsePairGrant checks what section 9.2 of the spec left
// unverified: that a raw map response carrying only a packet filter
// replaces the destination's whole filter, so a test can grant an app
// capability to one source toward one destination.
func TestRawMapResponsePairGrant(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	n, err := newTestnet()
	if err != nil {
		t.Fatal(err)
	}
	defer n.Close()
	_, alc, _, aIP := up(t, ctx, n, "a")
	_, blc, bKey, bIP := up(t, ctx, n, "b")
	_, _, _, cIP := up(t, ctx, n, "c")

	global := tailcfg.RawMessage(`{"alpns":["global"]}`)
	pair := tailcfg.RawMessage(`{"alpns":["pair"]}`)

	// A global grant reaches b from everyone.
	n.control.SetGlobalAppCaps(tailcfg.PeerCapMap{irohCap: {global}})
	waitCaps(t, ctx, blc, aIP, []tailcfg.RawMessage{global})
	waitCaps(t, ctx, blc, cIP, []tailcfg.RawMessage{global})

	// A raw filter-only response to b replaces b's filter: a holds the
	// pair value alone, c holds nothing, and the global grant is gone.
	grantPair(t, n, bKey, aIP, tailcfg.PeerCapMap{irohCap: {pair}})
	waitCaps(t, ctx, blc, aIP, []tailcfg.RawMessage{pair})
	waitCaps(t, ctx, blc, cIP, nil)
	// Nodes that got no raw response keep the global grant.
	waitCaps(t, ctx, alc, bIP, []tailcfg.RawMessage{global})

	// A second raw response replaces the first: revocation.
	grantPair(t, n, bKey, aIP, nil)
	waitCaps(t, ctx, blc, aIP, nil)

	// The raw filter still carries IP access: b still reaches a.
	if r, err := blc.WhoIs(ctx, aIP.String()); err != nil || r.Node == nil {
		t.Fatalf("WhoIs(a) on b after raw responses: %v", err)
	}
}
