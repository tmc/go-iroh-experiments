package irohtspolicy_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"

	"tailscale.com/derp/derpserver"
	"tailscale.com/ipn/store/mem"
	"tailscale.com/net/netns"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration/testcontrol"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// A testnet is a tailnet that lives in this process: a testcontrol
// coordination server, a DERP relay and a STUN server, all on loopback. It
// needs no account, no auth key and no network. It is irohtailnet's test
// tailnet with the control server kept, so tests can change the policy.
type testnet struct {
	control    *testcontrol.Server
	controlURL string
	dir        string
	closers    []func()
}

func newTestnet() (*testnet, error) {
	// tsnet's own tests turn netns off; with it on, sockets are bound to the
	// default route's interface and loopback servers are unreachable.
	netns.SetEnabled(false)
	n := &testnet{}
	dir, err := os.MkdirTemp("", "irohtspolicy-testnet-")
	if err != nil {
		return nil, err
	}
	n.dir = dir
	n.closers = append(n.closers, func() { os.RemoveAll(dir) })

	d := derpserver.New(key.NewNode(), logger.Discard)
	derp := httptest.NewUnstartedServer(derpserver.Handler(d))
	derp.Config.ErrorLog = logger.StdLogger(logger.Discard)
	derp.Config.TLSNextProto = make(map[string]func(*http.Server, *tls.Conn, http.Handler))
	derp.StartTLS()
	n.closers = append(n.closers, func() { derp.CloseClientConnections(); derp.Close(); d.Close() })

	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		n.Close()
		return nil, err
	}
	n.closers = append(n.closers, func() { pc.Close() })
	go serveSTUN(pc)

	derpPort, _ := strconv.Atoi(derp.Listener.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):])
	n.control = &testcontrol.Server{
		DERPMap: &tailcfg.DERPMap{Regions: map[tailcfg.DERPRegionID]*tailcfg.DERPRegion{
			1: {RegionID: 1, RegionCode: "test", Nodes: []*tailcfg.DERPNode{{
				Name:             "t1",
				RegionID:         1,
				HostName:         "127.0.0.1",
				IPv4:             "127.0.0.1",
				IPv6:             "none",
				STUNPort:         pc.LocalAddr().(*net.UDPAddr).Port,
				DERPPort:         derpPort,
				InsecureForTests: true,
				STUNTestIP:       "127.0.0.1",
			}}},
		}},
		DNSConfig: &tailcfg.DNSConfig{Proxied: true},
		TagOwners: map[string][]string{},
		Logf:      logger.Discard,
	}
	srv := httptest.NewServer(n.control)
	n.closers = append(n.closers, srv.Close)
	n.controlURL = srv.URL
	return n, nil
}

// node starts a tailnet device named name, advertising tags, and waits
// until it is up.
func (n *testnet) node(ctx context.Context, name string, tags ...string) (*tsnet.Server, error) {
	s := &tsnet.Server{
		Dir:           filepath.Join(n.dir, name),
		ControlURL:    n.controlURL,
		Hostname:      name,
		Store:         new(mem.Store),
		Ephemeral:     true,
		AdvertiseTags: tags,
		Logf:          logger.Discard,
		UserLogf:      logger.Discard,
	}
	if _, err := s.Up(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("up %s: %w", name, err)
	}
	n.closers = append(n.closers, func() { s.Close() })
	return s, nil
}

// self returns s's node key and its tailnet IPv4 address.
func self(ctx context.Context, s *tsnet.Server) (key.NodePublic, netip.Addr, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return key.NodePublic{}, netip.Addr{}, err
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return key.NodePublic{}, netip.Addr{}, err
	}
	if st.Self == nil {
		return key.NodePublic{}, netip.Addr{}, errors.New("no self in status")
	}
	ip4, _ := s.TailscaleIPs()
	return st.Self.PublicKey, ip4, nil
}

func (n *testnet) Close() {
	for i := len(n.closers) - 1; i >= 0; i-- {
		n.closers[i]()
	}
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
