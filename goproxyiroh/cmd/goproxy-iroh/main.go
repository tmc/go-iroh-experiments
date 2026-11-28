// Goproxy-iroh serves the Go module proxy protocol from an iroh swarm.
//
// Usage:
//
//	goproxy-iroh serve [-listen addr] [-store dir] [-max-bytes n] [-upstream url] [-ticket t] [-offline] [-mdns] [-bind addr]
//	goproxy-iroh ticket [-gateway url] [-readonly]
//	goproxy-iroh push -ticket t [-upstream url] [-mdns] [-bind addr] module@version...
//
// Serve runs a gateway: it speaks the GOPROXY protocol on -listen, answers
// from the swarm when it can, falls back to the -upstream proxy when it
// cannot, and publishes everything it fetched upstream into the swarm. With
// no -ticket it starts a new swarm and prints the ticket that joins it;
// with -store it keeps its blobs, its index replica, and, for a swarm it
// started, the index namespace across restarts.
//
// Point the go command at a running gateway:
//
//	GOPROXY=http://127.0.0.1:8090 go mod download
//
// Ticket prints the swarm ticket of a running gateway, and push publishes
// module versions into a swarm without serving HTTP. A pushing node keeps
// running until interrupted, because the versions it published are only
// available while a peer holds their blobs.
//
// By default endpoints bind to IPv6 loopback; pass -bind to serve a
// reachable address.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/goproxyiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/iroh/mdns"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/module"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
	goproxy-iroh serve [-listen addr] [-store dir] [-max-bytes n] [-upstream url] [-ticket t] [-offline] [-mdns] [-bind addr]
	goproxy-iroh ticket [-gateway url] [-readonly]
	goproxy-iroh push -ticket t [-upstream url] [-mdns] [-bind addr] module@version...
`)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("goproxy-iroh: ")
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = runServe(ctx, os.Args[2:])
	case "ticket":
		err = runTicket(ctx, os.Args[2:])
	case "push":
		err = runPush(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8090", "HTTP address to serve the GOPROXY protocol on")
	dir := fs.String("store", "", "directory to keep blobs and the index in (default: memory only)")
	maxBytes := fs.Int64("max-bytes", 0, "maximum disk cache size in bytes when -store is set (0 = unbounded)")
	upstream := fs.String("upstream", goproxyiroh.DefaultUpstream, "proxy to fall back to")
	ticketArg := fs.String("ticket", "", "ticket of the swarm to join (default: start a new one)")
	offline := fs.Bool("offline", false, "serve the swarm alone, never contacting the upstream proxy")
	enableMDNS := fs.Bool("mdns", false, "advertise and discover peers on the local network via mDNS")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if *offline {
		*upstream = ""
	}

	store, doc, closeStore, err := openStores(*dir, *maxBytes)
	if err != nil {
		return err
	}
	defer closeStore()
	nsID, namespace, canWrite, bootstrap, err := swarmKeys(*ticketArg, *dir)
	if err != nil {
		return err
	}
	n, err := bindNode(ctx, *bind, *enableMDNS, store, doc, nsID)
	if err != nil {
		return err
	}
	defer n.shutdown()

	getter := goproxyiroh.PeerBlobGetter(n.ep, func() []netaddr.EndpointAddr {
		return bootstrap
	})
	var node *goproxyiroh.Node
	if canWrite {
		node, err = goproxyiroh.NewNode(store, doc, namespace, getter)
	} else {
		node, err = goproxyiroh.NewReadOnlyNode(store, doc, nsID, getter)
	}
	if err != nil {
		return err
	}
	topic, err := n.gossip.Subscribe(ctx, node.Topic(), bootstrap)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer topic.Close()
	live, err := docs.StartLiveSync(ctx, n.ep, n.gossip, node.Namespace(), doc, docs.LiveSyncOptions{
		Bootstrap: bootstrap,
		BlobStore: store,
	})
	if err != nil {
		return fmt.Errorf("start live sync: %w", err)
	}
	defer live.Close()
	go node.Follow(ctx, topic)

	ticket := node.Ticket([]netaddr.EndpointAddr{n.addr()})
	roTicket := node.ReadOnlyTicket([]netaddr.EndpointAddr{n.addr()})
	server := &http.Server{
		Addr: *listen,
		Handler: &goproxyiroh.Gateway{
			Node:     node,
			Upstream: *upstream,
			Topic:    topic,
			Self:     n.ep.ID(),
			Ticket:   func() docs.DocTicket { return ticket },
			Logf:     log.Printf,
		},
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	fmt.Printf("serving the GOPROXY protocol on http://%s\n", *listen)
	fmt.Printf("  GOPROXY=http://%s\n", *listen)
	fmt.Printf("  iroh endpoint: %v\n", n.addr())
	if node.ReadOnly() {
		fmt.Printf("  mode: read-only mirror\n")
		fmt.Printf("  read-only ticket: %s\n", roTicket)
	} else {
		fmt.Printf("  swarm ticket: %s\n", ticket)
		fmt.Printf("  read-only ticket: %s\n", roTicket)
	}

	errc := make(chan error, 1)
	go func() { errc <- server.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return server.Shutdown(shutdown)
	}
}

func runTicket(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ticket", flag.ExitOnError)
	gateway := fs.String("gateway", "http://127.0.0.1:8090", "gateway to ask")
	readOnly := fs.Bool("readonly", false, "request a read-only mirror ticket")
	fs.Parse(args)
	u := strings.TrimSuffix(*gateway, "/") + goproxyiroh.TicketPath
	if *readOnly {
		u += "?readonly=1"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("ask gateway: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("read ticket: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("gateway %s: %s", *gateway, strings.TrimSpace(string(body)))
	}
	fmt.Printf("%s\n", strings.TrimSpace(string(body)))
	return nil
}

func runPush(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("push", flag.ExitOnError)
	dir := fs.String("store", "", "directory to keep blobs and the index in (default: memory only)")
	upstream := fs.String("upstream", goproxyiroh.DefaultUpstream, "proxy to fetch the versions from")
	ticketArg := fs.String("ticket", "", "ticket of the swarm to publish into (required)")
	enableMDNS := fs.Bool("mdns", false, "advertise and discover peers on the local network via mDNS")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if *ticketArg == "" {
		return errors.New("push: -ticket is required")
	}
	if fs.NArg() == 0 {
		return errors.New("push: no module versions given")
	}
	versions := make([]module.Version, 0, fs.NArg())
	for _, arg := range fs.Args() {
		path, version, ok := strings.Cut(arg, "@")
		if !ok {
			return fmt.Errorf("push: %q is not module@version", arg)
		}
		versions = append(versions, module.Version{Path: path, Version: version})
	}

	store, doc, closeStore, err := openStores(*dir, 0)
	if err != nil {
		return err
	}
	defer closeStore()
	ticket, err := docs.ParseTicket(*ticketArg)
	if err != nil {
		return fmt.Errorf("parse ticket: %w", err)
	}
	namespace, ok := ticket.Capability().Secret()
	if !ok {
		return errors.New("push: ticket carries no write capability")
	}
	n, err := bindNode(ctx, *bind, *enableMDNS, store, doc, namespace.ID())
	if err != nil {
		return err
	}
	defer n.shutdown()
	node, err := goproxyiroh.NewNode(store, doc, namespace, nil)
	if err != nil {
		return err
	}
	topic, err := n.gossip.Subscribe(ctx, node.Topic(), ticket.Nodes())
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer topic.Close()

	for _, mv := range versions {
		files, err := goproxyiroh.Fetch(ctx, nil, *upstream, mv)
		if err != nil {
			return err
		}
		hash, err := node.Publish(ctx, mv, files)
		if err != nil {
			return err
		}
		if err := goproxyiroh.Announce(ctx, topic, n.ep.ID(), mv, hash); err != nil {
			log.Print(err)
		}
		fmt.Printf("published %s as %v\n", mv, hash)
	}
	if err := docs.SyncErrors(docs.SyncTicket(ctx, n.ep, ticket, doc, store, docs.DefaultSyncConfig(), nil)); err != nil {
		return fmt.Errorf("sync index: %w", err)
	}
	fmt.Printf("serving blobs at %v; interrupt to stop\n", n.addr())
	<-ctx.Done()
	return nil
}

// openStores returns the blob store, index replica, and cleanup function to
// run with: on disk under dir (optionally wrapped in a bounded LRU cache when
// maxBytes > 0), or in memory when dir is empty.
func openStores(dir string, maxBytes int64) (blobs.Store, *docs.MemoryStore, func(), error) {
	if dir == "" {
		store, err := blobs.NewMemStore()
		if err != nil {
			return nil, nil, nil, fmt.Errorf("new blob store: %w", err)
		}
		return store, docs.NewMemoryStore(), func() {}, nil
	}
	fsStore, err := blobs.NewFSStore(filepath.Join(dir, "blobs"))
	if err != nil {
		return nil, nil, nil, fmt.Errorf("open blob store: %w", err)
	}
	var store blobs.Store = fsStore
	cleanup := func() { _ = fsStore.Close() }
	if maxBytes > 0 {
		cache, err := goproxyiroh.NewCache(fsStore, maxBytes)
		if err != nil {
			_ = fsStore.Close()
			return nil, nil, nil, fmt.Errorf("open blob cache: %w", err)
		}
		store = cache
		cleanup = func() { _ = cache.Close() }
	}
	doc, err := docs.NewFileStore(filepath.Join(dir, "index.docs"))
	if err != nil {
		cleanup()
		return nil, nil, nil, fmt.Errorf("open index: %w", err)
	}
	return store, doc, cleanup, nil
}

// swarmKeys returns the index namespace, optional write secret, whether the
// node can publish, and the peers to sync and fetch from. A read-only ticket
// joins the swarm as a mirror without write capability. A gateway that starts
// a swarm and keeps a store keeps the namespace too, so restarting it does not
// strand the gateways that joined.
func swarmKeys(ticketArg, dir string) (docs.NamespaceID, docs.NamespaceSecret, bool, []netaddr.EndpointAddr, error) {
	if ticketArg != "" {
		ticket, err := docs.ParseTicket(ticketArg)
		if err != nil {
			return docs.NamespaceID{}, docs.NamespaceSecret{}, false, nil, fmt.Errorf("parse ticket: %w", err)
		}
		cap := ticket.Capability()
		if secret, ok := cap.Secret(); ok {
			return secret.ID(), secret, true, ticket.Nodes(), nil
		}
		return cap.NamespaceID(), docs.NamespaceSecret{}, false, ticket.Nodes(), nil
	}
	if dir == "" {
		namespace, err := docs.GenerateNamespaceSecret()
		if err != nil {
			return docs.NamespaceID{}, docs.NamespaceSecret{}, false, nil, fmt.Errorf("generate namespace: %w", err)
		}
		return namespace.ID(), namespace, true, nil, nil
	}
	namespace, err := namespaceFile(filepath.Join(dir, "namespace.key"))
	if err != nil {
		return docs.NamespaceID{}, docs.NamespaceSecret{}, false, nil, err
	}
	return namespace.ID(), namespace, true, nil, nil
}

// namespaceFile returns the namespace secret stored in path, generating and
// storing one when the file does not exist.
func namespaceFile(path string) (docs.NamespaceSecret, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		var seed [32]byte
		if _, err := hex.Decode(seed[:], []byte(strings.TrimSpace(string(data)))); err != nil {
			return docs.NamespaceSecret{}, fmt.Errorf("read %s: %w", path, err)
		}
		return docs.NewNamespaceSecret(seed), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return docs.NamespaceSecret{}, fmt.Errorf("read %s: %w", path, err)
	}
	namespace, err := docs.GenerateNamespaceSecret()
	if err != nil {
		return docs.NamespaceSecret{}, fmt.Errorf("generate namespace: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return docs.NamespaceSecret{}, fmt.Errorf("create store dir: %w", err)
	}
	seed := namespace.Bytes()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return docs.NamespaceSecret{}, fmt.Errorf("write %s: %w", path, err)
	}
	return namespace, nil
}

// A node is one iroh endpoint serving the swarm's blobs, index, and gossip.
type node struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func bindNode(ctx context.Context, bind string, enableMDNS bool, store blobs.Store, doc *docs.MemoryStore, namespace docs.NamespaceID) (*node, error) {
	addr, err := netip.ParseAddrPort(bind)
	if err != nil {
		return nil, fmt.Errorf("parse bind address %q: %w", bind, err)
	}
	sk, err := key.GenerateSecretKey()
	if err != nil {
		return nil, fmt.Errorf("generate endpoint key: %w", err)
	}
	opts := []iroh.Option{
		iroh.WithSecretKey(sk),
		iroh.WithBindAddr(addr),
	}
	var mdnsDisc *mdns.Discovery
	if enableMDNS {
		var lookup *iroh.AddressLookupServices
		mdnsDisc, lookup = goproxyiroh.StartMDNS(ctx, sk.Public().EndpointID(), goproxyiroh.MDNSOptions{})
		opts = append(opts, iroh.WithAddressLookup(lookup))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("bind endpoint: %w", err)
	}
	if mdnsDisc != nil {
		goproxyiroh.PublishEndpointMDNS(mdnsDisc, ep)
	}
	gg := gossip.NewGossip(ep)
	handlers := map[string]iroh.ProtocolHandler{
		gossip.ALPN: gg.Handler(),
		blobs.ALPN:  blobStreamHandler{store: store},
		docs.ALPN: &docs.Handler{
			Store:     doc,
			BlobStore: store,
			Allow:     func(ns docs.NamespaceID, _ key.EndpointID) bool { return ns == namespace },
		},
	}
	router, err := iroh.NewRouter(ep, handlers, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		return nil, fmt.Errorf("new router: %w", err)
	}
	return &node{ep: ep, gossip: gg, router: router}, nil
}

func (n *node) addr() netaddr.EndpointAddr {
	return netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr())
}

func (n *node) shutdown() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = n.router.Shutdown(ctx)
	n.gossip.Shutdown(ctx)
	_ = n.ep.Shutdown(ctx)
}

// blobStreamHandler serves every stream of a blobs-ALPN connection from a
// local store.
type blobStreamHandler struct {
	store blobs.Store
}

func (h blobStreamHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
		return conn.AcceptStream(ctx)
	}, h.store)
}
