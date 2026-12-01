package irohtailnet

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tsnet"
)

// TransportID identifies this transport in a [netaddr.CustomAddr]. It is
// "tailnet" in ASCII. Two endpoints exchange datagrams only through
// transports that share it.
const TransportID uint64 = 0x7461696c6e6574

var (
	tailnet4 = netip.MustParsePrefix("100.64.0.0/10")
	tailnet6 = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
)

// IsTailnetAddr reports whether a is in a range Tailscale assigns to tailnet
// devices: 100.64.0.0/10 or fd7a:115c:a1e0::/48.
func IsTailnetAddr(a netip.Addr) bool {
	a = a.Unmap()
	return tailnet4.Contains(a) || tailnet6.Contains(a)
}

// A Transport carries iroh datagrams over a tailnet UDP socket.
type Transport struct {
	pc    net.PacketConn
	local netaddr.CustomAddr
	addr  netip.AddrPort
}

var (
	_ iroh.CustomTransport            = (*Transport)(nil)
	_ iroh.AdvertisingCustomTransport = (*Transport)(nil)
)

// Listen opens a UDP socket on s's tailnet IPv4 address and returns a
// Transport over it. Port 0 picks a free port. s must already be up.
func Listen(s *tsnet.Server, port uint16) (*Transport, error) {
	ip4, _ := s.TailscaleIPs()
	if !ip4.IsValid() {
		return nil, errors.New("irohtailnet: server has no tailnet address; call Up first")
	}
	pc, err := s.ListenPacket("udp4", netip.AddrPortFrom(ip4, port).String())
	if err != nil {
		return nil, fmt.Errorf("irohtailnet: listen: %w", err)
	}
	t, err := NewTransport(pc)
	if err != nil {
		pc.Close()
		return nil, err
	}
	return t, nil
}

// NewTransport returns a Transport over pc, which must be bound to a tailnet
// address. It takes ownership of pc. It refuses any other address, so a host
// socket cannot be passed in by mistake.
func NewTransport(pc net.PacketConn) (*Transport, error) {
	ap, err := addrPortOf(pc.LocalAddr())
	if err != nil {
		return nil, fmt.Errorf("irohtailnet: local address: %w", err)
	}
	if !IsTailnetAddr(ap.Addr()) || ap.Port() == 0 {
		return nil, fmt.Errorf("irohtailnet: local address %v is not a tailnet address", ap)
	}
	return &Transport{pc: pc, local: Encode(ap), addr: ap}, nil
}

// Addr returns the tailnet ip:port the transport listens on.
func (t *Transport) Addr() netip.AddrPort { return t.addr }

// Close closes the underlying socket.
func (t *Transport) Close() error { return t.pc.Close() }

// LocalCustomAddrs implements [iroh.AdvertisingCustomTransport].
func (t *Transport) LocalCustomAddrs(ctx context.Context) ([]netaddr.CustomAddr, error) {
	return []netaddr.CustomAddr{t.local}, ctx.Err()
}

// Serve implements [iroh.CustomTransport]. It drops any datagram whose source
// is not a tailnet address.
func (t *Transport) Serve(ctx context.Context, recv func(iroh.CustomDatagram) bool) {
	buf := make([]byte, 64<<10)
	for {
		if ctx.Err() != nil {
			return
		}
		t.pc.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
		n, from, err := t.pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		ap, err := addrPortOf(from)
		if err != nil || !IsTailnetAddr(ap.Addr()) {
			continue
		}
		// A false result is a full receive queue: the datagram is lost and
		// QUIC recovers, so the transport keeps running.
		recv(iroh.CustomDatagram{
			Remote:   Encode(ap),
			Local:    t.local,
			HasLocal: true,
			Data:     append([]byte(nil), buf[:n]...),
		})
	}
}

// Send implements [iroh.CustomTransport].
func (t *Transport) Send(remote netaddr.CustomAddr, _ *netaddr.CustomAddr, p []byte) bool {
	ap, ok := Decode(remote)
	if !ok || !IsTailnetAddr(ap.Addr()) {
		return false
	}
	_, err := t.pc.WriteTo(p, net.UDPAddrFromAddrPort(ap))
	return err == nil
}

// Decode returns the tailnet ip:port held in a, and whether a is an address
// of this transport.
func Decode(a netaddr.CustomAddr) (netip.AddrPort, bool) {
	if a.ID() != TransportID {
		return netip.AddrPort{}, false
	}
	var ap netip.AddrPort
	if err := ap.UnmarshalBinary(a.Data()); err != nil || !ap.IsValid() {
		return netip.AddrPort{}, false
	}
	return ap, true
}

// Encode returns the custom address of this transport that holds ap. A
// dialer that knows a peer's tailnet ip:port uses it to build the peer's
// [netaddr.EndpointAddr].
func Encode(ap netip.AddrPort) netaddr.CustomAddr {
	b, _ := ap.MarshalBinary()
	return netaddr.NewCustomAddr(TransportID, b)
}

func addrPortOf(a net.Addr) (netip.AddrPort, error) {
	if u, ok := a.(*net.UDPAddr); ok {
		ap := u.AddrPort()
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.AddrPort{}, err
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
}
