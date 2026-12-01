package irohtailnet_test

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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
// needs no account, no auth key and no network.
type testnet struct {
	controlURL string
	dir        string
	authKey    string // every device must log in with it, if set
	closers    []func()
}

// A testnetConfig chooses how the test control server admits devices.
type testnetConfig struct {
	// AuthKey, if set, is the only key control accepts.
	AuthKey string
	// Tags makes control apply the tags a device requests at signup.
	Tags bool
}

func newTestnet() (*testnet, error) { return newTestnetConfig(testnetConfig{}) }

func newTestnetConfig(cfg testnetConfig) (*testnet, error) {
	// tsnet's own tests turn netns off; with it on, sockets are bound to the
	// default route's interface and loopback servers are unreachable.
	netns.SetEnabled(false)
	n := &testnet{authKey: cfg.AuthKey}
	dir, err := os.MkdirTemp("", "irohtailnet-testnet-")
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
	control := &testcontrol.Server{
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
		DNSConfig:      &tailcfg.DNSConfig{Proxied: true},
		RequireAuthKey: cfg.AuthKey,
		Logf:           logger.Discard,
	}
	if cfg.Tags {
		control.TagOwners = map[string][]string{}
	}
	srv := httptest.NewServer(control)
	n.closers = append(n.closers, srv.Close)
	n.controlURL = srv.URL
	return n, nil
}

// node starts a tailnet device named name and waits until it is up.
func (n *testnet) node(ctx context.Context, name string) (*tsnet.Server, error) {
	s := &tsnet.Server{
		Dir:        filepath.Join(n.dir, name),
		ControlURL: n.controlURL,
		Hostname:   name,
		Store:      new(mem.Store),
		Ephemeral:  true,
		AuthKey:    n.authKey,
		Logf:       logger.Discard,
		UserLogf:   logger.Discard,
	}
	if _, err := s.Up(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("up %s: %w", name, err)
	}
	n.closers = append(n.closers, func() { s.Close() })
	return s, nil
}

// login returns the login name control gave s.
func login(ctx context.Context, s *tsnet.Server) (string, error) {
	lc, err := s.LocalClient()
	if err != nil {
		return "", err
	}
	st, err := lc.Status(ctx)
	if err != nil {
		return "", err
	}
	u, ok := st.User[st.Self.UserID]
	if !ok || u.LoginName == "" {
		return "", errors.New("no login for self")
	}
	return u.LoginName, nil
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
