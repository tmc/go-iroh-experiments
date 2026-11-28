package goproxyiroh

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

func TestReadOnlyNodeAndTickets(t *testing.T) {
	ctx := context.Background()
	files := newFixtureFiles(t)

	writer := newTestNode(t)
	if writer.ReadOnly() {
		t.Fatal("writer.ReadOnly() = true, want false")
	}
	if _, err := writer.Publish(ctx, fixture, files); err != nil {
		t.Fatalf("writer.Publish: %v", err)
	}

	writeTicket := writer.Ticket(nil)
	if _, ok := writeTicket.Capability().Secret(); !ok {
		t.Fatal("writer.Ticket() has no write capability")
	}

	roTicket := writer.ReadOnlyTicket(nil)
	if _, ok := roTicket.Capability().Secret(); ok {
		t.Fatal("writer.ReadOnlyTicket() unexpectedly carries a write secret")
	}
	if got, want := roTicket.Capability().NamespaceID(), writer.Namespace(); got != want {
		t.Fatalf("ReadOnlyTicket namespace = %v, want %v", got, want)
	}

	store, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	mirror, err := NewReadOnlyNode(store, docs.NewMemoryStore(), roTicket.Capability().NamespaceID(),
		func(ctx context.Context, hash blobs.Hash) ([]byte, error) {
			return blobs.ReadBlob(ctx, writer.Blobs(), hash)
		})
	if err != nil {
		t.Fatalf("NewReadOnlyNode: %v", err)
	}
	if !mirror.ReadOnly() {
		t.Fatal("mirror.ReadOnly() = false, want true")
	}
	if _, ok := mirror.Ticket(nil).Capability().Secret(); ok {
		t.Fatal("mirror.Ticket() unexpectedly carries a write secret")
	}
	if _, err := mirror.Publish(ctx, fixture, files); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("mirror.Publish err = %v, want %v", err, ErrReadOnly)
	}

	// Copy index entries and verify mirror can serve verified module files.
	for _, entry := range writer.Doc().Entries() {
		mirror.Doc().Put(entry)
	}
	for _, which := range []File{Info, Mod, Zip} {
		got, err := mirror.File(ctx, fixture, which)
		if err != nil {
			t.Fatalf("mirror.File(%s): %v", which, err)
		}
		if string(got) != string(files.File(which)) {
			t.Errorf("mirror.File(%s) = %d bytes, want %d", which, len(got), len(files.File(which)))
		}
	}
}

func TestGatewayTicketReadOnlyParam(t *testing.T) {
	ctx := context.Background()
	sk, err := key.GenerateSecretKey()
	if err != nil {
		t.Fatal(err)
	}
	addr := netaddr.NewEndpointAddr(sk.Public().EndpointID()).WithIP(netip.MustParseAddrPort("[::1]:1234"))
	gateway, node := newTestGateway(t, "")
	gateway.Ticket = func() docs.DocTicket { return node.Ticket([]netaddr.EndpointAddr{addr}) }
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	tests := []struct {
		name      string
		path      string
		wantWrite bool
	}{
		{"default write ticket", TicketPath, true},
		{"readonly=1", TicketPath + "?readonly=1", false},
		{"readonly=true", TicketPath + "?readonly=true", false},
		{"readonly=0", TicketPath + "?readonly=0", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			body, status := get(t, ctx, server, tt.path)
			if status != http.StatusOK {
				t.Fatalf("GET %s = %d, want 200", tt.path, status)
			}
			parsed, err := docs.ParseTicket(strings.TrimSpace(string(body)))
			if err != nil {
				t.Fatalf("ParseTicket(%q): %v", body, err)
			}
			if parsed.Capability().NamespaceID() != node.Namespace() {
				t.Errorf("namespace = %v, want %v", parsed.Capability().NamespaceID(), node.Namespace())
			}
			_, hasWrite := parsed.Capability().Secret()
			if hasWrite != tt.wantWrite {
				t.Errorf("hasWrite = %v, want %v", hasWrite, tt.wantWrite)
			}
		})
	}
}

func TestNetworkReadOnlyMirror(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	files := newFixtureFiles(t)
	nodeA, err := NewSwarm()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := nodeA.Publish(ctx, fixture, files); err != nil {
		t.Fatal(err)
	}
	peerA := newPeer(t, ctx, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: nodeA.Blobs()},
		docs.ALPN: &docs.Handler{
			Store:     nodeA.Doc(),
			BlobStore: nodeA.Blobs(),
			Allow:     func(ns docs.NamespaceID, _ key.EndpointID) bool { return ns == nodeA.Namespace() },
		},
	})

	roTicket := nodeA.ReadOnlyTicket([]netaddr.EndpointAddr{peerA.addr()})
	if _, ok := roTicket.Capability().Secret(); ok {
		t.Fatal("read-only ticket unexpectedly carries a write secret")
	}

	peerB := newPeer(t, ctx, nil)
	storeB, err := blobs.NewMemStore()
	if err != nil {
		t.Fatal(err)
	}
	nodeB, err := NewReadOnlyNode(storeB, docs.NewMemoryStore(), roTicket.Capability().NamespaceID(),
		PeerBlobGetter(peerB.ep, func() []netaddr.EndpointAddr {
			return roTicket.Nodes()
		}))
	if err != nil {
		t.Fatal(err)
	}

	if _, err := docs.Sync(ctx, peerB.ep, peerA.addr(), nodeB.Namespace(), nodeB.Doc(), nodeB.Blobs(), docs.DefaultSyncConfig()); err != nil {
		t.Fatalf("docs.Sync: %v", err)
	}

	gwB := httptest.NewServer(&Gateway{
		Node: nodeB,
		Logf: t.Logf,
	})
	t.Cleanup(gwB.Close)

	body, status := get(t, ctx, gwB, "/example.com/fixture/@v/v1.0.0.zip")
	if status != http.StatusOK {
		t.Fatalf("GET .zip from read-only mirror = %d, want 200", status)
	}
	if string(body) != string(files.Zip) {
		t.Fatalf("read-only mirror .zip = %d bytes, want %d", len(body), len(files.Zip))
	}
	if _, err := nodeB.Publish(ctx, fixture, files); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("read-only mirror Publish = %v, want %v", err, ErrReadOnly)
	}
}
