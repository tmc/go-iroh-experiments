package directpath

import (
	"context"
	"fmt"
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func listenUDP(network string, addr *net.UDPAddr, iface string) (*net.UDPConn, error) {
	if iface == "" {
		return net.ListenUDP(network, addr)
	}
	index, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("find interface %q: %w", iface, err)
	}
	config := net.ListenConfig{Control: func(_, _ string, raw syscall.RawConn) error {
		var socketErr error
		if err := raw.Control(func(fd uintptr) {
			if network == "udp4" {
				socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, index.Index)
				return
			}
			socketErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_BOUND_IF, index.Index)
		}); err != nil {
			return fmt.Errorf("control UDP socket: %w", err)
		}
		if socketErr != nil {
			return fmt.Errorf("bind UDP socket to interface %q: %w", iface, socketErr)
		}
		return nil
	}}
	packetConn, err := config.ListenPacket(context.Background(), network, addr.String())
	if err != nil {
		return nil, err
	}
	conn, ok := packetConn.(*net.UDPConn)
	if !ok {
		packetConn.Close()
		return nil, fmt.Errorf("listen %s did not return a UDP socket", network)
	}
	return conn, nil
}
