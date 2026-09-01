package directpath

import (
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
)

const testTransportID = 0x64707468

func TestUDPTransportCustomPath(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	serverTransport := newTestUDPTransport(t)
	defer serverTransport.Close()
	clientTransport := newTestUDPTransport(t)
	defer clientTransport.Close()

	server, err := iroh.Bind(ctx,
		iroh.WithALPNs("directpath-test/1"),
		iroh.WithCustomTransport(serverTransport),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Shutdown(context.Background())
	client, err := iroh.Bind(ctx,
		iroh.WithALPNs("directpath-test/1"),
		iroh.WithCustomTransport(clientTransport),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Shutdown(context.Background())

	serverAddr := server.Addr()
	if len(serverAddr.IPAddrs()) != 0 {
		t.Fatalf("server advertised IP addresses: %v", serverAddr.IPAddrs())
	}
	if !hasCustomAddr(serverAddr, testTransportID) {
		t.Fatalf("server did not advertise custom address: %v", serverAddr)
	}

	accepted := make(chan error, 1)
	go func() {
		conn, err := server.Accept(ctx)
		if err != nil {
			accepted <- err
			return
		}
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			accepted <- err
			return
		}
		defer stream.Close()
		buf := make([]byte, len("custom packet path"))
		if _, err := io.ReadFull(stream, buf); err != nil {
			accepted <- err
			return
		}
		_, err = stream.Write(buf)
		accepted <- err
	}()

	conn, err := client.Connect(ctx, serverAddr, "directpath-test/1")
	if err != nil {
		t.Fatalf("connect custom path: %v", err)
	}
	defer conn.Close()
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	if _, err := io.WriteString(stream, "custom packet path"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len("custom packet path"))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != "custom packet path" {
		t.Fatalf("echo = %q", got)
	}
	if err := <-accepted; err != nil {
		t.Fatalf("server: %v", err)
	}
	if !hasSelectedCustomPath(conn, testTransportID) {
		t.Fatalf("no selected custom path: %v", conn.Paths())
	}
}

func TestUDPTransportAvailability(t *testing.T) {
	tx := newTestUDPTransport(t)
	defer tx.Close()
	ctx := context.Background()
	if addrs, err := tx.LocalCustomAddrs(ctx); err != nil || len(addrs) != 1 {
		t.Fatalf("initial addresses = %v, %v", addrs, err)
	}
	if !tx.SetEnabled(false) {
		t.Fatal("SetEnabled(false) did not report a change")
	}
	if addrs, err := tx.LocalCustomAddrs(ctx); err != nil || len(addrs) != 0 {
		t.Fatalf("disabled addresses = %v, %v", addrs, err)
	}
	if tx.SetEnabled(false) {
		t.Fatal("second SetEnabled(false) reported a change")
	}
}

func TestUDPTransportsApply(t *testing.T) {
	awdl := newTestUDPTransport(t)
	defer awdl.Close()
	thunderbolt, err := NewUDPTransport(testTransportID+1, Thunderbolt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer thunderbolt.Close()
	transports := UDPTransports{AWDL: awdl, Thunderbolt: thunderbolt}
	selection := &Selection{Kind: Thunderbolt}
	changed, err := transports.Apply(selection)
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("Apply did not report a change")
	}
	if addrs, _ := awdl.LocalCustomAddrs(context.Background()); len(addrs) != 0 {
		t.Fatalf("AWDL addresses after Thunderbolt selection = %v", addrs)
	}
	if addrs, _ := thunderbolt.LocalCustomAddrs(context.Background()); len(addrs) != 1 {
		t.Fatalf("Thunderbolt addresses after selection = %v", addrs)
	}
	if _, err := transports.Apply(&Selection{Kind: RDMA}); err == nil {
		t.Fatal("Apply accepted RDMA without an RDMA transport")
	}
}

func TestUDPTransportsRefreshAddr(t *testing.T) {
	ctx := context.Background()
	awdl := newTestUDPTransport(t)
	defer awdl.Close()
	thunderbolt, err := NewUDPTransport(testTransportID+1, Thunderbolt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer thunderbolt.Close()
	ep, err := iroh.Bind(ctx,
		iroh.WithCustomTransport(awdl),
		iroh.WithCustomTransport(thunderbolt),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)

	watcher := ep.WatchAddr()
	if _, err := watcher.Updated(ctx); err != nil {
		t.Fatal(err)
	}
	transports := UDPTransports{AWDL: awdl, Thunderbolt: thunderbolt}
	changed, err := transports.Apply(&Selection{Kind: Thunderbolt})
	if err != nil {
		t.Fatal(err)
	}
	if !changed {
		t.Fatal("Apply did not change the advertised transport set")
	}
	ep.RefreshAddr()
	got, err := watcher.Updated(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if hasCustomAddr(got, testTransportID) || !hasCustomAddr(got, testTransportID+1) {
		t.Fatalf("refreshed custom addresses = %v", got.Addrs())
	}
}

func TestLinkControllerReconcile(t *testing.T) {
	ctx := context.Background()
	awdl := newTestUDPTransport(t)
	defer awdl.Close()
	thunderbolt, err := NewUDPTransport(testTransportID+1, Thunderbolt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer thunderbolt.Close()
	ep, err := iroh.Bind(ctx,
		iroh.WithCustomTransport(awdl),
		iroh.WithCustomTransport(thunderbolt),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(ctx)

	watcher := ep.WatchAddr()
	if _, err := watcher.Updated(ctx); err != nil {
		t.Fatal(err)
	}
	controller := LinkController{
		Endpoint:   ep,
		Transports: UDPTransports{AWDL: awdl, Thunderbolt: thunderbolt},
	}
	available := func(kind LinkKind) Link {
		return Link{Kind: kind, Interface: string(kind) + "0", Addresses: []string{"127.0.0.1/8"}, State: Available}
	}
	local := Inventory{Links: []Link{available(AWDL), available(Thunderbolt)}}
	remote := Inventory{Links: []Link{available(AWDL)}}
	selection, changed, err := controller.Reconcile(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || selection == nil || selection.Kind != AWDL {
		t.Fatalf("first Reconcile = %v, %v, %v", selection, changed, err)
	}
	got, err := watcher.Updated(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !hasCustomAddr(got, testTransportID) || hasCustomAddr(got, testTransportID+1) {
		t.Fatalf("AWDL custom addresses = %v", got.Addrs())
	}

	remote.Links = append(remote.Links, available(Thunderbolt))
	selection, changed, err = controller.Reconcile(local, remote)
	if err != nil {
		t.Fatal(err)
	}
	if !changed || selection == nil || selection.Kind != Thunderbolt {
		t.Fatalf("second Reconcile = %v, %v, %v", selection, changed, err)
	}
	got, err = watcher.Updated(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if hasCustomAddr(got, testTransportID) || !hasCustomAddr(got, testTransportID+1) {
		t.Fatalf("Thunderbolt custom addresses = %v", got.Addrs())
	}
}

func TestUDPTransportRejectsWrongID(t *testing.T) {
	tx := newTestUDPTransport(t)
	defer tx.Close()
	remote := netaddr.NewCustomAddr(testTransportID+1, []byte("127.0.0.1:1"))
	if tx.SendPacket(remote, nil, []byte("packet")) {
		t.Fatal("SendPacket accepted a remote address with the wrong id")
	}
	local := netaddr.NewCustomAddr(testTransportID+1, []byte("127.0.0.1:1"))
	if tx.SendPacket(netaddr.NewCustomAddr(testTransportID, []byte("127.0.0.1:1")), &local, []byte("packet")) {
		t.Fatal("SendPacket accepted a local address with the wrong id")
	}
}

func TestUDPTransportContinuesAfterDrop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sender := newTestUDPTransport(t)
	defer sender.Close()
	receiver := newTestUDPTransport(t)
	defer receiver.Close()
	addrs, err := receiver.LocalCustomAddrs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(addrs) != 1 {
		t.Fatalf("receiver addresses = %v", addrs)
	}
	got := make(chan string, 2)
	go receiver.ServePackets(ctx, func(packet iroh.Packet) bool {
		defer packet.Free()
		got <- string(packet.Data)
		return false
	})
	if !sender.SendPacket(addrs[0], nil, []byte("drop")) {
		t.Fatal("send dropped packet")
	}
	if !sender.SendPacket(addrs[0], nil, []byte("later")) {
		t.Fatal("send later packet")
	}
	for _, want := range []string{"drop", "later"} {
		select {
		case value := <-got:
			if value != want {
				t.Fatalf("packet = %q, want %q", value, want)
			}
		case <-time.After(time.Second):
			t.Fatalf("did not receive %q after drop", want)
		}
	}
}

func TestParseCustomUDPAddr(t *testing.T) {
	tests := []struct {
		name string
		data string
		want string
		ok   bool
	}{
		{"IPv4", "127.0.0.1:1234", "127.0.0.1:1234", true},
		{"IPv6 zone", "[fe80::1%awdl0]:1234", "[fe80::1%awdl0]:1234", true},
		{"hostname", "localhost:1234", "", false},
		{"zero port", "127.0.0.1:0", "", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := parseCustomUDPAddr(netaddr.NewCustomAddr(testTransportID, []byte(test.data)))
			if test.ok {
				if err != nil {
					t.Fatal(err)
				}
				if got.String() != test.want {
					t.Fatalf("address = %q, want %q", got, test.want)
				}
			} else if err == nil {
				t.Fatal("parse succeeded")
			}
		})
	}
}

func TestNewUDPTransportRejectsUnspecified(t *testing.T) {
	_, err := NewUDPTransport(testTransportID, AWDL, &net.UDPAddr{IP: net.IPv4zero})
	if err == nil {
		t.Fatalf("NewUDPTransport error = %v, want error", err)
	}
}

func TestNewUDPTransportWithSocketAdvertisesConcreteAddress(t *testing.T) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	port := conn.LocalAddr().(*net.UDPAddr).Port
	tx, err := NewUDPTransportWithSocket(testTransportID, AWDL, conn, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	defer tx.Close()
	addrs, err := tx.LocalCustomAddrs(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(addrs[0].Data()), net.JoinHostPort("127.0.0.1", strconv.Itoa(port)); got != want {
		t.Fatalf("advertised address = %q, want %q", got, want)
	}
}

func newTestUDPTransport(t *testing.T) *UDPTransport {
	t.Helper()
	tx, err := NewUDPTransport(testTransportID, AWDL, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return tx
}

func hasCustomAddr(addr netaddr.EndpointAddr, id uint64) bool {
	for _, transportAddr := range addr.Addrs() {
		custom, ok := transportAddr.(netaddr.CustomAddr)
		if ok && custom.ID() == id {
			return true
		}
	}
	return false
}

func hasSelectedCustomPath(conn *iroh.Conn, id uint64) bool {
	for _, path := range conn.Paths() {
		custom, ok := path.Addr.(netaddr.CustomAddr)
		if path.Selected && ok && custom.ID() == id {
			return true
		}
	}
	return false
}
