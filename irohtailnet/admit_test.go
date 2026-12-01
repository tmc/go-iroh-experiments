package irohtailnet

import (
	"context"
	"errors"
	"net/netip"
	"testing"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type fakeWhoIs map[string]*apitype.WhoIsResponse

func (f fakeWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	r, ok := f[addr]
	if !ok {
		return nil, errors.New("no such peer")
	}
	return r, nil
}

func user(login string) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Name: "laptop."},
		UserProfile: &tailcfg.UserProfile{LoginName: login},
	}
}

func tagged(login string, tags ...string) *apitype.WhoIsResponse {
	return &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{Name: "server.", Tags: tags},
		UserProfile: &tailcfg.UserProfile{LoginName: login},
	}
}

func TestAdmit(t *testing.T) {
	alice := netip.MustParseAddrPort("100.64.0.1:41641")
	bob := netip.MustParseAddrPort("100.64.0.2:41641")
	srv := netip.MustParseAddrPort("100.64.0.3:41641")
	ghost := netip.MustParseAddrPort("100.64.0.9:41641")
	who := fakeWhoIs{
		alice.String(): user("alice@example.com"),
		bob.String():   user("bob@example.com"),
		srv.String():   tagged("tagged-devices", "tag:server"),
	}
	tests := []struct {
		name  string
		allow Allowlist
		src   netip.AddrPort
		ok    bool
		want  bool
	}{
		{"listed login", Allowlist{"alice@example.com"}, alice, true, true},
		{"unlisted login", Allowlist{"alice@example.com"}, bob, true, false},
		{"empty list", nil, alice, true, false},
		{"tag entry", Allowlist{"tag:server"}, srv, true, true},
		{"other tag", Allowlist{"tag:db"}, srv, true, false},
		{"tagged placeholder login", Allowlist{"tagged-devices"}, srv, true, false},
		{"user vs tag entry", Allowlist{"tag:server"}, alice, true, false},
		{"whois error", Allowlist{"alice@example.com"}, ghost, true, false},
		{"no tailnet path", Allowlist{"alice@example.com"}, netip.AddrPort{}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := &Admit{WhoIs: who, Allow: tt.allow}
			err := a.admit(context.Background(), tt.src, tt.ok, "ep1")
			if got := err == nil; got != tt.want {
				t.Fatalf("admit = %v, want allowed=%v", err, tt.want)
			}
			if err != nil {
				var rej *iroh.HandshakeRejectError
				if !errors.As(err, &rej) || rej.Code != RejectCode {
					t.Fatalf("refusal is %v, want a handshake reject with code %#x", err, RejectCode)
				}
			}
		})
	}
}

func TestAdmitNoLookup(t *testing.T) {
	a := &Admit{Allow: Allowlist{"alice@example.com"}}
	if err := a.admit(context.Background(), netip.MustParseAddrPort("100.64.0.1:1"), true, "ep1"); err == nil {
		t.Fatal("admit without WhoIs allowed a peer")
	}
}

func TestIsTailnetAddr(t *testing.T) {
	tests := []struct {
		addr string
		want bool
	}{
		{"100.64.0.0", true},
		{"100.64.0.1", true},
		{"100.127.255.255", true},
		{"100.63.255.255", false},
		{"100.128.0.0", false},
		{"::ffff:100.100.1.1", true},
		{"fd7a:115c:a1e0::1", true},
		{"fd7a:115c:a1e0:ffff:ffff:ffff:ffff:ffff", true},
		{"fd7a:115c:a1e1::1", false},
		{"8.8.8.8", false},
		{"192.168.1.10", false},
		{"127.0.0.1", false},
		{"::1", false},
	}
	for _, tt := range tests {
		if got := IsTailnetAddr(netip.MustParseAddr(tt.addr)); got != tt.want {
			t.Errorf("IsTailnetAddr(%s) = %v, want %v", tt.addr, got, tt.want)
		}
	}
}

func TestTailnetSource(t *testing.T) {
	tn := netip.MustParseAddrPort("100.64.0.5:7000")
	lan := netip.MustParseAddrPort("192.168.1.5:7000")
	tests := []struct {
		name  string
		paths []iroh.PathInfo
		want  netip.AddrPort
		ok    bool
	}{
		{"tailnet custom path", []iroh.PathInfo{{HasAddr: true, Addr: Encode(tn)}}, tn, true},
		{"ip path", []iroh.PathInfo{{HasAddr: true, Addr: netaddr.IPAddr{Addr: tn}}}, netip.AddrPort{}, false},
		{"custom path off the tailnet", []iroh.PathInfo{{HasAddr: true, Addr: Encode(lan)}}, netip.AddrPort{}, false},
		{"other transport", []iroh.PathInfo{{HasAddr: true, Addr: netaddr.NewCustomAddr(1, []byte("x"))}}, netip.AddrPort{}, false},
		{"no address", []iroh.PathInfo{{}}, netip.AddrPort{}, false},
		{"no paths", nil, netip.AddrPort{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := tailnetSource(tt.paths)
			if got != tt.want || ok != tt.ok {
				t.Fatalf("tailnetSource = %v, %v; want %v, %v", got, ok, tt.want, tt.ok)
			}
		})
	}
}

func TestDecodeRoundTrip(t *testing.T) {
	for _, s := range []string{"100.64.0.5:7000", "[fd7a:115c:a1e0::5]:7000"} {
		ap := netip.MustParseAddrPort(s)
		got, ok := Decode(Encode(ap))
		if !ok || got != ap {
			t.Errorf("Decode(Encode(%v)) = %v, %v", ap, got, ok)
		}
	}
	if _, ok := Decode(netaddr.NewCustomAddr(TransportID+1, nil)); ok {
		t.Error("Decode accepted another transport's address")
	}
}
