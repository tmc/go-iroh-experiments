// Command custom-udp-probe tests one directpath UDPTransport link.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

const payload = "directpath-custom-udp-probe/1"

type offer struct {
	Address string `json:"address"`
}

type result struct {
	Role    string `json:"role"`
	Kind    string `json:"kind"`
	Verdict string `json:"verdict"`
	Remote  string `json:"remote"`
	Local   string `json:"local"`
}

func main() {
	if err := directpath.StartMacApp("DirectPath UDP Probe", "com.tmc.directpath.udpprobe"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: custom-udp-probe listen|dial")
	}
	switch args[0] {
	case "listen":
		return listen(ctx, args[1:])
	case "dial":
		return dial(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func listen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	bindText := fs.String("bind", "", "numeric local UDP address host:port")
	kindText := fs.String("kind", "", "awdl or thunderbolt")
	interfaceName := fs.String("interface", "", "local network interface for the UDP socket")
	wildcard := fs.Bool("wildcard-receive", false, "receive through a wildcard UDP socket")
	timeout := fs.Duration("timeout", time.Minute, "receive timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tx, kind, err := newTransport(*kindText, *bindText, *interfaceName, *wildcard)
	if err != nil {
		return err
	}
	defer tx.Close()
	addrs, err := tx.LocalCustomAddrs(ctx)
	if err != nil {
		return err
	}
	if err := json.NewEncoder(os.Stdout).Encode(offer{Address: addrs[0].String()}); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	return receive(ctx, tx, kind, func(packet iroh.Packet) error {
		defer packet.Free()
		if string(packet.Data) != payload {
			return fmt.Errorf("unexpected payload %q", packet.Data)
		}
		if !tx.SendPacket(packet.Remote, &packet.Local, []byte(payload)) {
			return errors.New("send acknowledgement")
		}
		return json.NewEncoder(os.Stdout).Encode(result{
			Role:    "listen",
			Kind:    string(kind),
			Verdict: "PASS",
			Remote:  packet.Remote.String(),
			Local:   packet.Local.String(),
		})
	})
}

func dial(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	bindText := fs.String("bind", "", "numeric local UDP address host:port")
	kindText := fs.String("kind", "", "awdl or thunderbolt")
	interfaceName := fs.String("interface", "", "local network interface for the UDP socket")
	wildcard := fs.Bool("wildcard-receive", false, "receive through a wildcard UDP socket")
	peerText := fs.String("peer-addr", "", "listener custom address")
	timeout := fs.Duration("timeout", time.Minute, "round-trip timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tx, kind, err := newTransport(*kindText, *bindText, *interfaceName, *wildcard)
	if err != nil {
		return err
	}
	defer tx.Close()
	peer, err := netaddr.ParseCustomAddr(*peerText)
	if err != nil {
		return fmt.Errorf("parse peer address: %w", err)
	}
	if peer.ID() != tx.ID() {
		return fmt.Errorf("peer transport id %d, want %d", peer.ID(), tx.ID())
	}
	if !tx.SendPacket(peer, nil, []byte(payload)) {
		return errors.New("send probe")
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	return receive(ctx, tx, kind, func(packet iroh.Packet) error {
		defer packet.Free()
		if packet.Remote.String() != peer.String() {
			return fmt.Errorf("acknowledgement from %s, want %s", packet.Remote, peer)
		}
		if string(packet.Data) != payload {
			return fmt.Errorf("unexpected acknowledgement %q", packet.Data)
		}
		return json.NewEncoder(os.Stdout).Encode(result{
			Role:    "dial",
			Kind:    string(kind),
			Verdict: "PASS",
			Remote:  packet.Remote.String(),
			Local:   packet.Local.String(),
		})
	})
}

func receive(ctx context.Context, tx *directpath.UDPTransport, kind directpath.LinkKind, handle func(iroh.Packet) error) error {
	done := make(chan error, 1)
	go tx.ServePackets(ctx, func(packet iroh.Packet) bool {
		select {
		case done <- handle(packet):
		case <-ctx.Done():
		}
		return false
	})
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("%s probe: %w", kind, ctx.Err())
	}
}

func newTransport(kindText, bindText, interfaceName string, wildcard bool) (*directpath.UDPTransport, directpath.LinkKind, error) {
	if bindText == "" {
		return nil, "", errors.New("bind is required")
	}
	kind, id, err := transportForKind(kindText)
	if err != nil {
		return nil, "", err
	}
	bind, err := parseUDPAddr(bindText)
	if err != nil {
		return nil, "", err
	}
	if wildcard {
		if interfaceName != "" {
			return nil, "", errors.New("interface and wildcard-receive cannot be used together")
		}
		network := "udp6"
		wildcardIP := net.IPv6unspecified
		if bind.IP.To4() != nil {
			network = "udp4"
			wildcardIP = net.IPv4zero
		}
		conn, err := net.ListenUDP(network, &net.UDPAddr{IP: wildcardIP, Port: bind.Port})
		if err != nil {
			return nil, "", fmt.Errorf("listen %s: %w", network, err)
		}
		tx, err := directpath.NewUDPTransportWithSocket(id, kind, conn, bind)
		if err != nil {
			conn.Close()
			return nil, "", err
		}
		return tx, kind, nil
	}
	tx, err := directpath.NewUDPTransportOnInterface(id, kind, bind, interfaceName)
	if err != nil {
		return nil, "", err
	}
	return tx, kind, nil
}

func transportForKind(text string) (directpath.LinkKind, uint64, error) {
	switch directpath.LinkKind(strings.ToLower(text)) {
	case directpath.AWDL:
		return directpath.AWDL, 0x4157444c, nil
	case directpath.Thunderbolt:
		return directpath.Thunderbolt, 0x54424f4c54, nil
	default:
		return "", 0, errors.New("kind must be awdl or thunderbolt")
	}
}

func parseUDPAddr(text string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil {
		return nil, fmt.Errorf("parse bind address: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil || port == 0 {
		return nil, errors.New("bind port is invalid")
	}
	host, zone, _ := strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil, errors.New("bind host must be a concrete numeric IP address")
	}
	return &net.UDPAddr{IP: ip, Port: int(port), Zone: zone}, nil
}
