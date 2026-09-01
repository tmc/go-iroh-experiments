//go:build !darwin

package directpath

import "net"

func listenUDP(network string, addr *net.UDPAddr, iface string) (*net.UDPConn, error) {
	return net.ListenUDP(network, addr)
}
