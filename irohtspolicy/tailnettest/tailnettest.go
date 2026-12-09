// Package tailnettest runs tailnets for tests: tsnet nodes, a control
// server, and grants of app capabilities between nodes. It touches no
// real tailnet and uses no real auth key.
//
// [New] runs everything in the test process on tailscale's testcontrol,
// with a DERP relay and a STUN server on loopback. testcontrol compiles
// no policy file, so [Net.SetGrants] writes each destination's packet
// filter directly. [NewHeadscale] runs a headscale control server in a
// container instead and applies a real policy file, compiled by
// headscale; it needs Docker and is skipped unless the environment
// variable named by [HeadscaleEnv] is set.
//
// Both kinds run the same scenarios: add a node, change a grant, revoke
// it, tag a node. Only the in-process kind can mark a node as shared in
// from another tailnet ([Net.ShareIn]).
package tailnettest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// A Node is one tsnet device on a test tailnet.
type Node struct {
	Name     string
	Server   *tsnet.Server
	Local    *local.Client
	Key      key.NodePublic
	IP       netip.Addr // tailnet IPv4
	StableID string
	Tags     []string
}

// A Grant gives Src the capability Cap toward Dst, with Values. If
// SrcTag is set, the source is every node with that tag instead, and
// headscale resolves the tag itself.
type Grant struct {
	Src, Dst *Node
	SrcTag   string
	Cap      tailcfg.PeerCapability
	Values   []tailcfg.RawMessage
}

// A control is what differs between the in-process and headscale
// tailnets.
type control interface {
	// join returns the ControlURL and AuthKey for a new node with tags,
	// and whether the node must advertise them itself rather than take
	// them from its auth key.
	join(ctx context.Context, name string, tags []string) (url, authKey string, advertise bool, err error)
	// setGrants makes grants the whole app-capability policy. Every node
	// reaches every other at the IP layer either way.
	setGrants(ctx context.Context, nodes []*Node, grants []Grant) error
	close()
}

// A Net is a test tailnet.
type Net struct {
	t       testing.TB
	dir     string
	derpMap *tailcfg.DERPMap
	ctl     control

	mu    sync.Mutex
	nodes []*Node
}

// infra starts a DERP relay and a STUN server on loopback, reachable at
// host, and returns their map.
func infra(t testing.TB, host string) *tailcfg.DERPMap {
	t.Helper()
	// tsnet's own tests turn netns off; with it on, sockets are bound to
	// the default route's interface and loopback servers are unreachable.
	netns.SetEnabled(false)
	d := derpserver.New(key.NewNode(), logger.Discard)
	derp := httptest.NewUnstartedServer(derpserver.Handler(d))
	derp.Config.ErrorLog = logger.StdLogger(logger.Discard)
	derp.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	derp.StartTLS()
	t.Cleanup(func() { derp.CloseClientConnections(); derp.Close(); d.Close() })

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go serveSTUN(pc)

	derpPort := derp.Listener.Addr().(*net.TCPAddr).Port
	return &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
		1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
			Name:             "t1",
			RegionID:         1,
			HostName:         host,
			IPv4:             host,
			IPv6:             "none",
			STUNPort:         pc.LocalAddr().(*net.UDPAddr).Port,
			DERPPort:         derpPort,
			InsecureForTests: true,
			STUNTestIP:       host,
		}}},
	}}
}

// New returns an in-process tailnet on tailscale's testcontrol. It is
// closed when the test ends.
func New(t testing.TB) *Net {
	t.Helper()
	n := &Net{t: t, dir: t.TempDir()}
	n.derpMap = infra(t, "127.0.0.1")
	c := &testControl{srv: &testcontrol.Server{
		DERPMap:   n.derpMap,
		DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		TagOwners: map[string][]string{},
		Logf:      logger.Discard,
	}}
	hs := httptest.NewServer(c.srv)
	t.Cleanup(hs.Close)
	c.url = hs.URL
	n.ctl = c
	return n
}

// Control returns the testcontrol server of an in-process Net, or nil.
func (n *Net) Control() *testcontrol.Server {
	if c, ok := n.ctl.(*testControl); ok {
		return c.srv
	}
	return nil
}

// Node starts a device named name with tags and waits until it is up.
func (n *Net) Node(ctx context.Context, name string, tags ...string) *Node {
	n.t.Helper()
	url, authKey, advertise, err := n.ctl.join(ctx, name, tags)
	if err != nil {
		n.t.Fatalf("tailnettest: join %s: %v", name, err)
	}
	s := &tsnet.Server{
		Dir:        filepath.Join(n.dir, name),
		ControlURL: url,
		AuthKey:    authKey,
		Hostname:   name,
		Store:      new(mem.Store),
		Ephemeral:  true,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	if advertise {
		s.AdvertiseTags = tags
	}
	if os.Getenv("TAILNETTEST_VERBOSE") != "" {
		s.UserLogf = n.t.Logf
	}
	if _, err := s.Up(ctx); err != nil {
		s.Close()
		n.t.Fatalf("tailnettest: up %s: %v", name, err)
	}
	n.t.Cleanup(func() { s.Close() })
	lc, err := s.LocalClient()
	if err != nil {
		n.t.Fatal(err)
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil || st.Self == nil {
		n.t.Fatalf("tailnettest: status of %s: %v", name, err)
	}
	ip4, _ := s.TailscaleIPs()
	node := &Node{Name: name, Server: s, Local: lc, Key: st.Self.PublicKey, IP: ip4, StableID: string(st.Self.ID), Tags: tags}
	n.mu.Lock()
	n.nodes = append(n.nodes, node)
	n.mu.Unlock()
	return node
}

// SetGrants makes grants the tailnet's whole app-capability policy,
// replacing any before. Every node keeps IP access to every other.
//
// In process, every node is sent a fresh map response whose packet filter
// carries the grants; testcontrol then sends it no automatic updates, so
// call SetGrants again after adding a node. With headscale, the policy
// file is rewritten and reloaded.
//
// SetGrants does not wait for the nodes to apply the change; see
// [Net.WaitCaps].
func (n *Net) SetGrants(ctx context.Context, grants ...Grant) error {
	n.mu.Lock()
	nodes := slices.Clone(n.nodes)
	n.mu.Unlock()
	if err := n.ctl.setGrants(ctx, nodes, grants); err != nil {
		return fmt.Errorf("set grants: %w", err)
	}
	return nil
}

// WaitCaps waits until at's WhoIs for from reports values for capability
// name (none, if values is empty), for up to 30 seconds. Values are
// compared as compact JSON.
func (n *Net) WaitCaps(ctx context.Context, at, from *Node, name tailcfg.PeerCapability, values ...tailcfg.RawMessage) error {
	want := compact(values)
	deadline := time.Now().Add(30 * time.Second)
	var got []tailcfg.RawMessage
	var err error
	for time.Now().Before(deadline) {
		resp, werr := at.Local.WhoIs(ctx, from.IP.String())
		err = werr
		if werr == nil {
			got = compact(resp.CapMap[name])
			if slices.Equal(got, want) {
				return nil
			}
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%s's WhoIs(%s).CapMap[%s] = %q (err %v), want %q", at.Name, from.Name, name, got, err, want)
}

// ShareIn marks node, for every other node, as shared in from another
// tailnet. Only an in-process Net supports it.
func (n *Net) ShareIn(node *Node) error {
	c, ok := n.ctl.(*testControl)
	if !ok {
		return errors.New("sharing needs the in-process control server")
	}
	tn := c.srv.Node(node.Key).Clone()
	tn.Sharer = tn.User + 1000
	c.srv.UpdateNode(tn)
	// Nodes already sent grants get no automatic update; send them again.
	c.mu.Lock()
	grants := c.grants
	c.mu.Unlock()
	if grants != nil {
		return n.SetGrants(context.Background(), grants...)
	}
	return nil
}

// testControl is the in-process control: testcontrol.
type testControl struct {
	srv *testcontrol.Server
	url string

	mu     sync.Mutex
	grants []Grant // as last set; nil before the first SetGrants
}

func (c *testControl) join(context.Context, string, []string) (string, string, bool, error) {
	return c.url, "", true, nil
}

// setGrants sends each node the map response testcontrol would send it
// now, with a CapGrant added to its packet filter for each grant whose
// destination it is. It is sent as a raw map response, after which
// testcontrol sends that node nothing on its own; setGrants is therefore
// called again after every change, so the node also learns of new peers.
func (c *testControl) setGrants(_ context.Context, nodes []*Node, grants []Grant) error {
	c.mu.Lock()
	c.grants = grants
	c.mu.Unlock()
	for _, dst := range nodes {
		res, err := c.srv.MapResponse(&tailcfg.MapRequest{NodeKey: dst.Key})
		if err != nil || res == nil {
			return fmt.Errorf("map response for %s: %v", dst.Name, err)
		}
		rules := res.PacketFilter
		for _, g := range grants {
			if g.Dst != dst {
				continue
			}
			var srcs []string
			for _, n := range nodes {
				if n == g.Src || g.SrcTag != "" && slices.Contains(n.Tags, g.SrcTag) {
					srcs = append(srcs, n.IP.String())
				}
			}
			rules = append(rules, tailcfg.FilterRule{
				SrcIPs: srcs,
				CapGrant: []tailcfg.CapGrant{{
					Dsts:   []netip.Prefix{tsaddr.AllIPv4(), tsaddr.AllIPv6()},
					CapMap: tailcfg.PeerCapMap{g.Cap: g.Values},
				}},
			})
		}
		res.PacketFilter = rules
		if !c.srv.AddRawMapResponse(dst.Key, res) {
			return fmt.Errorf("node %s is not connected", dst.Name)
		}
	}
	return nil
}

func (c *testControl) close() {}

func compact(vs []tailcfg.RawMessage) []tailcfg.RawMessage {
	out := []tailcfg.RawMessage{}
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

func serveSTUN(pc net.PacketConn) {
	buf := make([]byte, 64<<10)
	for {
		nr, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		txid, err := stun.ParseBindingRequest(buf[:nr])
		if err != nil {
			continue
		}
		ap := from.(*net.UDPAddr).AddrPort()
		pc.WriteTo(stun.Response(txid, ap), from)
	}
}
