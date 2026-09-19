package main

import (
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
)

// forwarder is a UDP relay that can blackhole itself. It gives the probe a
// direct route it owns: an endpoint pins the forwarder's address as its
// externally reachable address, the peer hole-punches to it, and the probe can
// then stop delivering packets on that route without touching either
// endpoint's own socket.
//
// The zero value is not usable. Use [newForwarder].
type forwarder struct {
	ln      *net.UDPConn
	target  *net.UDPAddr
	blocked atomic.Bool

	fwd     atomic.Uint64 // datagrams relayed toward the target
	back    atomic.Uint64 // datagrams relayed toward the peer
	dropped atomic.Uint64 // datagrams discarded while blocked

	mu    sync.Mutex
	peers map[string]*net.UDPConn
}

// newForwarder listens on loopback and forwards to target.
func newForwarder(target *net.UDPAddr) (*forwarder, error) {
	ln, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("listen forwarder: %w", err)
	}
	return &forwarder{ln: ln, target: target, peers: make(map[string]*net.UDPConn)}, nil
}

// addr is the address peers dial to reach the forwarder.
func (f *forwarder) addr() *net.UDPAddr { return f.ln.LocalAddr().(*net.UDPAddr) }

// block stops delivery in both directions. Packets are dropped, not refused,
// so the peer sees a silent route rather than an error.
func (f *forwarder) block(blocked bool) { f.blocked.Store(blocked) }

// counts reports datagrams relayed toward the target, relayed toward the
// peer, and discarded while blocked.
func (f *forwarder) counts() (fwd, back, dropped uint64) {
	return f.fwd.Load(), f.back.Load(), f.dropped.Load()
}

func (f *forwarder) Close() error {
	f.mu.Lock()
	for _, c := range f.peers {
		c.Close()
	}
	f.peers = nil
	f.mu.Unlock()
	return f.ln.Close()
}

// serve forwards datagrams until the forwarder is closed.
func (f *forwarder) serve() {
	buf := make([]byte, 64<<10)
	for {
		n, from, err := f.ln.ReadFromUDP(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if f.blocked.Load() {
			f.dropped.Add(1)
			continue
		}
		up, err := f.upstream(from)
		if err != nil {
			continue
		}
		up.Write(buf[:n])
		f.fwd.Add(1)
	}
}

// upstream returns the socket carrying from's traffic to the target, creating
// it and its return path on first use.
func (f *forwarder) upstream(from *net.UDPAddr) (*net.UDPConn, error) {
	key := from.String()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.peers == nil {
		return nil, errors.New("forwarder is closed")
	}
	if up, ok := f.peers[key]; ok {
		return up, nil
	}
	up, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}, f.target)
	if err != nil {
		return nil, fmt.Errorf("dial forwarder target: %w", err)
	}
	f.peers[key] = up
	reply := *from
	go f.serveReturn(up, &reply)
	return up, nil
}

func (f *forwarder) serveReturn(up *net.UDPConn, to *net.UDPAddr) {
	buf := make([]byte, 64<<10)
	for {
		n, err := up.Read(buf)
		if err != nil {
			return
		}
		if f.blocked.Load() {
			f.dropped.Add(1)
			continue
		}
		if _, err := f.ln.WriteToUDP(buf[:n], to); err != nil {
			return
		}
		f.back.Add(1)
	}
}
