package directpath

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
)

func TestInventoryControl(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	available := func(kind LinkKind, address string) Link {
		return Link{Kind: kind, Interface: string(kind) + "0", Addresses: []string{address}, State: Available}
	}
	clientInventory := Inventory{Links: []Link{available(AWDL, "fe80::1/64")}}
	serverInventory := Inventory{Links: []Link{available(AWDL, "fe80::2/64")}}
	serverDone := make(chan error, 1)
	go func() {
		_, _, err := ReplyInventory(server, serverInventory)
		serverDone <- err
	}()
	reply, err := RequestInventory(client, ControlRequest{
		RunID:     "run",
		Challenge: "challenge",
		Inventory: clientInventory,
	}, clientInventory)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Selection == nil || reply.Selection.Kind != AWDL {
		t.Fatalf("selection = %v", reply.Selection)
	}
	if err := <-serverDone; err != nil {
		t.Fatal(err)
	}
}

func TestInventoryControlOverIroh(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server, err := iroh.Bind(ctx,
		iroh.WithALPNs("directpath-control-test/1"),
		iroh.WithBindAddr(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), 0)),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := iroh.Bind(ctx, iroh.WithALPNs("directpath-control-test/1"), iroh.WithoutRelayTransports())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())
	serverInventory := Inventory{Links: []Link{{Kind: AWDL, Interface: "awdl0", Addresses: []string{"fe80::2/64"}, State: Available}}}
	done := make(chan error, 1)
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			done <- err
			return
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			done <- err
			return
		}
		_, _, err = ReplyInventory(stream, serverInventory)
		done <- err
	}()
	conn, err := client.Connect(ctx, server.Addr(), "directpath-control-test/1")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	clientInventory := Inventory{Links: []Link{{Kind: AWDL, Interface: "awdl0", Addresses: []string{"fe80::1/64"}, State: Available}}}
	reply, err := RequestInventory(stream, ControlRequest{RunID: "run", Challenge: "challenge", Inventory: clientInventory}, clientInventory)
	if err != nil {
		t.Fatal(err)
	}
	if reply.Selection == nil || reply.Selection.Kind != AWDL {
		t.Fatalf("selection = %v", reply.Selection)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestInventoryControlRejectsEmptyBinding(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	done := make(chan error, 1)
	go func() {
		_, _, err := ReplyInventory(server, Inventory{})
		done <- err
	}()
	if _, err := RequestInventory(client, ControlRequest{}, Inventory{}); err == nil {
		t.Fatal("RequestInventory accepted empty binding")
	}
	client.Close()
	if err := <-done; err == nil {
		t.Fatal("ReplyInventory accepted empty binding")
	}
}
