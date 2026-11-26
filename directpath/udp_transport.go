package directpath

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

// UDPTransport is a custom datagram transport over one UDP socket.
//
// It is useful for demonstrating a custom path over an address bound to a
// particular interface. It does not implement RDMA. Callers must use an RDMA
// CustomTransport before treating an RDMA inventory entry as available.
type UDPTransport struct {
	id   uint64
	kind LinkKind
	conn *net.UDPConn

	local netaddr.CustomAddr

	mu            sync.RWMutex
	enabled       bool
	pool          sync.Pool
	sent          atomic.Uint64
	received      atomic.Uint64
	lastSendError string
}

// UDPTransportStats reports packets accepted and sent by a UDPTransport.
type UDPTransportStats struct {
	Sent          uint64
	Received      uint64
	LastSendError string
}

var _ iroh.CustomTransport = (*UDPTransport)(nil)
var _ iroh.AdvertisingCustomTransport = (*UDPTransport)(nil)

// NewUDPTransport opens a UDP socket at addr for a link of kind. addr must
// name a numeric, concrete local address; an unspecified address could let the
// operating system choose an unintended interface. For an IPv6 scoped address,
// the socket is bound to addr.Zone when the platform supports it.
func NewUDPTransport(id uint64, kind LinkKind, addr *net.UDPAddr) (*UDPTransport, error) {
	return NewUDPTransportOnInterface(id, kind, addr, addrZone(addr))
}

// NewUDPTransportOnInterface opens a UDP socket at addr and binds it to iface
// when the platform supports interface-bound UDP sockets. iface may be empty.
// On platforms without that socket option, iface is ignored.
func NewUDPTransportOnInterface(id uint64, kind LinkKind, addr *net.UDPAddr, iface string) (*UDPTransport, error) {
	if id == 0 {
		return nil, errors.New("udp transport id is zero")
	}
	if kind == "" {
		return nil, errors.New("udp transport link kind is empty")
	}
	if addr == nil || len(addr.IP) == 0 || addr.IP.IsUnspecified() {
		return nil, errors.New("udp transport local address is unspecified")
	}
	if iface == "" {
		iface = addr.Zone
	}
	network := "udp6"
	if addr.IP.To4() != nil {
		network = "udp4"
	}
	conn, err := listenUDP(network, addr, iface)
	if err != nil {
		return nil, fmt.Errorf("listen %s: %w", network, err)
	}
	return NewUDPTransportWithSocket(id, kind, conn, conn.LocalAddr().(*net.UDPAddr))
}

func addrZone(addr *net.UDPAddr) string {
	if addr == nil {
		return ""
	}
	return addr.Zone
}

// NewUDPTransportWithSocket constructs a UDP transport using conn and advertises
// addr. conn must be bound to addr's port. The caller transfers ownership of
// conn to the returned transport.
//
// A caller can bind conn to an unspecified address and supply a concrete addr.
// This is useful on systems that receive a link-local UDP packet only through a
// wildcard socket, while routing sends by the concrete peer address.
func NewUDPTransportWithSocket(id uint64, kind LinkKind, conn *net.UDPConn, addr *net.UDPAddr) (*UDPTransport, error) {
	if id == 0 {
		return nil, errors.New("udp transport id is zero")
	}
	if kind == "" {
		return nil, errors.New("udp transport link kind is empty")
	}
	if conn == nil {
		return nil, errors.New("udp transport socket is nil")
	}
	if addr == nil || len(addr.IP) == 0 || addr.IP.IsUnspecified() || addr.Port == 0 {
		return nil, errors.New("udp transport local address is unspecified")
	}
	bound, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || bound.Port != addr.Port {
		return nil, errors.New("udp transport socket port does not match local address")
	}
	local, err := customUDPAddr(id, addr)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return &UDPTransport{id: id, kind: kind, conn: conn, local: local, enabled: true}, nil
}

// ID returns the transport identifier used by the transport's addresses.
func (t *UDPTransport) ID() uint64 { return t.id }

// Kind returns the link class represented by t.
func (t *UDPTransport) Kind() LinkKind { return t.kind }

// LocalCustomAddrs reports t's local address when it is enabled.
func (t *UDPTransport) LocalCustomAddrs(ctx context.Context) ([]netaddr.CustomAddr, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.enabled {
		return nil, nil
	}
	return []netaddr.CustomAddr{t.local}, nil
}

// SetEnabled changes whether t advertises its local address.
func (t *UDPTransport) SetEnabled(enabled bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.enabled == enabled {
		return false
	}
	t.enabled = enabled
	return true
}

// Close closes the UDP socket.
func (t *UDPTransport) Close() error { return t.conn.Close() }

// Stats returns a snapshot of UDP packet activity for t.
func (t *UDPTransport) Stats() UDPTransportStats {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return UDPTransportStats{Sent: t.sent.Load(), Received: t.received.Load(), LastSendError: t.lastSendError}
}

// Serve receives UDP datagrams until ctx is done or the socket closes.
func (t *UDPTransport) Serve(ctx context.Context, recv func(iroh.CustomDatagram) bool) {
	for {
		if err := t.conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond)); err != nil {
			return
		}
		buf := t.buffer()
		n, remote, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			t.putBuffer(buf)
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if err, ok := err.(net.Error); ok && err.Timeout() {
				continue
			}
			continue
		}
		t.received.Add(1)
		remoteAddr, err := customUDPAddr(t.id, remote)
		if err != nil {
			t.putBuffer(buf)
			continue
		}
		data := append([]byte(nil), buf[:n]...)
		t.putBuffer(buf)
		recv(iroh.CustomDatagram{
			Remote:   remoteAddr,
			Local:    t.local,
			HasLocal: true,
			Data:     data,
		})
	}
}

// Send sends p to remote without retaining p.
func (t *UDPTransport) Send(remote netaddr.CustomAddr, local *netaddr.CustomAddr, p []byte) bool {
	if remote.ID() != t.id || local != nil && local.ID() != t.id {
		return false
	}
	addr, err := parseCustomUDPAddr(remote)
	if err != nil {
		return false
	}
	n, err := t.conn.WriteToUDP(p, addr)
	ok := err == nil && n == len(p)
	if ok {
		t.sent.Add(1)
		t.mu.Lock()
		t.lastSendError = ""
		t.mu.Unlock()
	} else {
		t.mu.Lock()
		if err != nil {
			t.lastSendError = err.Error()
		} else {
			t.lastSendError = io.ErrShortWrite.Error()
		}
		t.mu.Unlock()
	}
	return ok
}

func (t *UDPTransport) buffer() []byte {
	if buf, ok := t.pool.Get().([]byte); ok {
		return buf[:cap(buf)]
	}
	return make([]byte, 64<<10)
}

func (t *UDPTransport) putBuffer(buf []byte) {
	if cap(buf) != 64<<10 {
		return
	}
	t.pool.Put(buf[:cap(buf)])
}

func customUDPAddr(id uint64, addr *net.UDPAddr) (netaddr.CustomAddr, error) {
	if addr == nil || addr.IP == nil || addr.IP.IsUnspecified() || addr.Port == 0 {
		return netaddr.CustomAddr{}, errors.New("udp transport local address is invalid")
	}
	return netaddr.NewCustomAddr(id, []byte(addr.String())), nil
}

func parseCustomUDPAddr(addr netaddr.CustomAddr) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(string(addr.Data()))
	if err != nil {
		return nil, fmt.Errorf("parse custom UDP address: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("parse custom UDP address: invalid port")
	}
	host, zone, _ := strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil, errors.New("parse custom UDP address: host is not a usable IP address")
	}
	if ip.To4() != nil && zone != "" {
		return nil, errors.New("parse custom UDP address: IPv4 address has a zone")
	}
	return &net.UDPAddr{IP: ip, Port: int(port), Zone: zone}, nil
}

// UDPTransports is a set of UDP custom transports, one for each link class.
// Apply updates their advertised address set to match a negotiated selection.
type UDPTransports map[LinkKind]*UDPTransport

// Apply enables only the transport for selection. A nil selection disables all
// transports. It returns an error without changing availability when selection
// names a class that has no transport.
func (ts UDPTransports) Apply(selection *Selection) (bool, error) {
	for kind, tx := range ts {
		if tx != nil && tx.Kind() != kind {
			return false, fmt.Errorf("UDP transport kind %s registered as %s", tx.Kind(), kind)
		}
	}
	if selection != nil {
		tx, ok := ts[selection.Kind]
		if !ok || tx == nil {
			return false, fmt.Errorf("no UDP transport for selected %s link", selection.Kind)
		}
	}
	changed := false
	for kind, tx := range ts {
		if tx == nil {
			continue
		}
		changed = tx.SetEnabled(selection != nil && kind == selection.Kind) || changed
	}
	return changed, nil
}

// LinkController applies mutually negotiated link selections to an endpoint's
// UDP custom transports. The zero value is not ready to use: Transports must
// contain each link class that can become available.
type LinkController struct {
	Endpoint   *iroh.Endpoint
	Transports UDPTransports

	renegotiator Renegotiator
}

// Reconcile chooses the best mutually available link and updates custom
// address advertisements. If Endpoint supports RefreshAddr, it is called after
// an address-set change. The caller is responsible for exchanging inventories
// with the peer.
func (c *LinkController) Reconcile(local, remote Inventory) (*Selection, bool, error) {
	selection, selectionChanged := c.renegotiator.Reconcile(local, remote)
	addressesChanged, err := c.Transports.Apply(selection)
	if err != nil {
		return selection, false, err
	}
	if addressesChanged && c.Endpoint != nil {
		if refresher, ok := any(c.Endpoint).(interface{ RefreshAddr() }); ok {
			refresher.RefreshAddr()
		}
	}
	return selection, selectionChanged || addressesChanged, nil
}
