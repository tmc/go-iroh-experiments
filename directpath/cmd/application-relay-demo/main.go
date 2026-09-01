// Command application-relay-demo demonstrates an explicit Iroh relay hop.
//
// It is an application relay, not an Iroh routing feature: a relay process
// accepts a client stream, connects to a target endpoint, and forwards the
// bytes. Its result must not be compared with a direct-link measurement.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const alpn = "directpath-application-relay-demo/1"

func main() {
	if err := directpath.StartMacApp("DirectPath Relay Demo", "com.tmc.directpath.relaydemo"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("application-relay-demo", flag.ContinueOnError)
	mode := fs.String("mode", "", "target, relay, or client")
	bindText := fs.String("bind", "", "concrete local UDP address host:port")
	peerIDText := fs.String("peer-id", "", "relay: target ID; client: relay ID")
	peerIPText := fs.String("peer-ip", "", "relay: target IP; client: relay IP")
	message := fs.String("message", "application-relay", "client payload")
	timeout := fs.Duration("timeout", 2*time.Minute, "operation timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	bind, err := netip.ParseAddrPort(*bindText)
	if err != nil || !bind.IsValid() || bind.Addr().IsUnspecified() {
		return errors.New("bind must be a concrete numeric address and port")
	}
	if *mode != "target" && *mode != "relay" && *mode != "client" {
		return errors.New("mode must be target, relay, or client")
	}
	if *mode != "target" && (*peerIDText == "" || *peerIPText == "") {
		return errors.New("peer-id and peer-ip are required")
	}
	if *mode == "target" || *mode == "relay" {
		return serve(ctx, *mode, bind, *peerIDText, *peerIPText)
	}
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	return client(ctx, bind, *peerIDText, *peerIPText, []byte(*message))
}

func serve(ctx context.Context, mode string, bind netip.AddrPort, peerIDText, peerIPText string) error {
	ep, err := iroh.Bind(ctx, iroh.WithALPNs(alpn), iroh.WithBindAddr(bind))
	if err != nil {
		return fmt.Errorf("bind endpoint: %w", err)
	}
	defer ep.Shutdown(context.Background())
	fmt.Printf("ENDPOINT_ID=%s\nENDPOINT_IP=%s\n", ep.ID(), ep.LocalAddr())
	if mode == "target" {
		for {
			conn, err := ep.Accept(ctx)
			if err != nil {
				return fmt.Errorf("accept target: %w", err)
			}
			go echo(ctx, conn)
		}
	}
	target, err := peer(peerIDText, peerIPText)
	if err != nil {
		return err
	}
	for {
		conn, err := ep.Accept(ctx)
		if err != nil {
			return fmt.Errorf("accept relay client: %w", err)
		}
		go forward(ctx, ep, conn, target)
	}
}

func echo(ctx context.Context, conn *iroh.Conn) {
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	defer stream.Close()
	data, err := io.ReadAll(stream)
	if err != nil {
		return
	}
	_, _ = stream.Write(data)
}

func forward(ctx context.Context, ep *iroh.Endpoint, incoming *iroh.Conn, target netaddr.EndpointAddr) {
	in, err := incoming.AcceptStream(ctx)
	if err != nil {
		return
	}
	defer in.Close()
	outgoing, err := ep.Connect(ctx, target, alpn)
	if err != nil {
		return
	}
	out, err := outgoing.OpenStreamSync(ctx)
	if err != nil {
		return
	}
	defer out.Close()
	if _, err := io.Copy(out, in); err != nil {
		return
	}
	if err := out.Close(); err != nil {
		return
	}
	_, _ = io.Copy(in, out)
}

func client(ctx context.Context, bind netip.AddrPort, relayIDText, relayIPText string, message []byte) error {
	ep, err := iroh.Bind(ctx, iroh.WithALPNs(alpn), iroh.WithBindAddr(bind))
	if err != nil {
		return fmt.Errorf("bind endpoint: %w", err)
	}
	defer ep.Shutdown(context.Background())
	relay, err := peer(relayIDText, relayIPText)
	if err != nil {
		return err
	}
	conn, err := ep.Connect(ctx, relay, alpn)
	if err != nil {
		return fmt.Errorf("connect relay: %w", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open relay stream: %w", err)
	}
	defer stream.Close()
	if _, err := stream.Write(message); err != nil {
		return fmt.Errorf("write relay stream: %w", err)
	}
	if err := stream.Close(); err != nil {
		return fmt.Errorf("close relay stream: %w", err)
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		return fmt.Errorf("read relay stream: %w", err)
	}
	if !bytes.Equal(got, message) {
		return errors.New("relay response did not match request")
	}
	fmt.Printf("RESULT route=application-relay verdict=PASS bytes=%d\n", len(message))
	return nil
}

func peer(idText, ipText string) (netaddr.EndpointAddr, error) {
	id, err := key.ParseEndpointID(idText)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("parse peer id: %w", err)
	}
	ip, err := netip.ParseAddrPort(ipText)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("parse peer IP: %w", err)
	}
	return netaddr.NewEndpointAddr(id).WithIP(ip), nil
}
