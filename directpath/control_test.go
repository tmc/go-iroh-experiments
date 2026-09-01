package directpath

import (
	"net"
	"testing"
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
