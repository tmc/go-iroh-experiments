// Sumdb-iroh runs a verifying Go checksum database mirror and local GOSUMDB
// HTTP gateway backed by iroh blobs, gossip, and optional mDNS LAN discovery.
//
// Usage:
//
//	sumdb-iroh serve [-listen addr] [-upstream url] [-key verifier] [-origin line] [-store dir] [-ticket t] [-mdns] [-offline] [-bind addr]
//	sumdb-iroh ticket [-gateway url]
//	sumdb-iroh status [-gateway url]
//	sumdb-iroh lookup [-gateway url] [-key verifier] module@version
//	sumdb-iroh verify [-gateway url] [-key verifier] module@version
package main

import (
	"bytes"
	"context"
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
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/sumdbiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/note"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
	sumdb-iroh serve [-listen addr] [-upstream url] [-key verifier] [-origin line] [-store dir] [-ticket t] [-mdns] [-offline] [-bind addr] [-sync-interval dur]
	sumdb-iroh ticket [-gateway url]
	sumdb-iroh status [-gateway url]
	sumdb-iroh lookup [-gateway url] [-key verifier] module@version
	sumdb-iroh verify [-gateway url] [-key verifier] module@version
`)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("sumdb-iroh: ")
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
		err = runGetPath(ctx, os.Args[2:], sumdbiroh.TicketPath)
	case "status":
		err = runGetPath(ctx, os.Args[2:], sumdbiroh.StatusPath)
	case "lookup", "verify":
		err = runLookup(ctx, os.Args[1], os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8091", "HTTP address to serve the GOSUMDB protocol on")
	upstream := fs.String("upstream", sumdbiroh.DefaultUpstream, "upstream sumdb URL to fall back to")
	verifierKey := fs.String("key", sumdbiroh.DefaultVerifierKey, "sumdb verifier key")
	origin := fs.String("origin", sumdbiroh.DefaultOrigin, "expected checkpoint origin line")
	storeDir := fs.String("store", "", "directory for persistent blob storage (default: in-memory)")
	ticketArg := fs.String("ticket", "", "comma-separated peer endpoint tickets to bootstrap from")
	enableMDNS := fs.Bool("mdns", false, "enable local-network mDNS peer discovery")
	offline := fs.Bool("offline", false, "serve from local store and iroh peers only, never contacting upstream")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind the iroh endpoint on")
	syncInterval := fs.Duration("sync-interval", 0, "optional interval to poll upstream /latest and announce on gossip")
	fs.Parse(args)

	if *offline {
		*upstream = ""
	}
	v, err := note.NewVerifier(*verifierKey)
	if err != nil {
		return fmt.Errorf("parse verifier key: %w", err)
	}

	var store blobs.Store
	if *storeDir != "" {
		fsStore, err := blobs.NewFSStore(*storeDir)
		if err != nil {
			return fmt.Errorf("open blob store %s: %w", *storeDir, err)
		}
		store = fsStore
	} else {
		memStore, err := blobs.NewMemStore()
		if err != nil {
			return fmt.Errorf("new memory blob store: %w", err)
		}
		store = memStore
	}

	var mirrorOpts []sumdbiroh.MirrorOption
	mirrorOpts = append(mirrorOpts, sumdbiroh.WithOrigin(*origin))
	var upFetcher sumdbiroh.Fetcher
	if *upstream != "" {
		upFetcher = sumdbiroh.HTTPFetcher{Base: *upstream}
		mirrorOpts = append(mirrorOpts, sumdbiroh.WithUpstream(upFetcher))
	}
	mirror, err := sumdbiroh.NewMirror(v, store, mirrorOpts...)
	if err != nil {
		return err
	}

	bindAddr, err := netip.ParseAddrPort(*bind)
	if err != nil {
		return fmt.Errorf("parse -bind %q: %w", *bind, err)
	}
	var bootstrap []netaddr.EndpointAddr
	if *ticketArg != "" {
		for _, tok := range strings.Split(*ticketArg, ",") {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			addr, err := endpointticket.Decode(tok)
			if err != nil {
				return fmt.Errorf("decode -ticket %q: %w", tok, err)
			}
			bootstrap = append(bootstrap, addr)
		}
	}

	node, err := sumdbiroh.NewNode(ctx, mirror, sumdbiroh.NodeOptions{
		BindAddr:   bindAddr,
		Bootstrap:  bootstrap,
		EnableMDNS: *enableMDNS,
		Logf:       log.Printf,
	})
	if err != nil {
		return err
	}
	defer func() {
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = node.Shutdown(shutCtx)
	}()

	go func() {
		if err := node.Follow(ctx); err != nil && ctx.Err() == nil {
			log.Printf("gossip follow stopped: %v", err)
		}
	}()

	if *syncInterval > 0 && upFetcher != nil {
		go func() {
			ticker := time.NewTicker(*syncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					msg, err := upFetcher.Fetch(ctx, "/latest")
					if err != nil {
						log.Printf("poll upstream /latest: %v", err)
						continue
					}
					if _, err := mirror.AdoptCheckpoint(ctx, msg, upFetcher); err != nil {
						log.Printf("adopt checkpoint: %v", err)
						continue
					}
					_ = node.Announce(ctx)
				}
			}
		}()
	}

	gw := &sumdbiroh.Gateway{
		Mirror:    mirror,
		SumDBName: v.Name(),
		Ticket:    node.Ticket,
		Endpoint:  func() string { return node.Endpoint().ID().String() },
		PeerCount: func() int { return len(node.Peers()) },
		Logf:      log.Printf,
	}
	srv := &http.Server{
		Addr:        *listen,
		Handler:     gw,
		BaseContext: func(net.Listener) context.Context { return ctx },
	}

	fmt.Printf("serving GOSUMDB gateway on http://%s\n", *listen)
	fmt.Printf("  GOSUMDB=\"%s http://%s\"\n", *verifierKey, *listen)
	fmt.Printf("  iroh endpoint: %v\n", node.Addr())
	fmt.Printf("  ticket: %s\n", node.Ticket())

	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return nil
	}
}

func runGetPath(ctx context.Context, args []string, path string) error {
	fs := flag.NewFlagSet(strings.TrimPrefix(path, "/@"), flag.ExitOnError)
	gateway := fs.String("gateway", "http://127.0.0.1:8091", "URL of a running sumdb-iroh gateway")
	fs.Parse(args)

	url := strings.TrimRight(*gateway, "/") + path
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	_, err = os.Stdout.Write(body)
	return err
}

func runLookup(ctx context.Context, cmdName string, args []string) error {
	fs := flag.NewFlagSet(cmdName, flag.ExitOnError)
	gateway := fs.String("gateway", "http://127.0.0.1:8091", "URL of a running sumdb-iroh gateway")
	verifierKey := fs.String("key", sumdbiroh.DefaultVerifierKey, "sumdb verifier key")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: sumdb-iroh %s [-gateway url] [-key verifier] module@version", cmdName)
	}
	modPath, modVer, ok := strings.Cut(fs.Arg(0), "@")
	if !ok || modPath == "" || modVer == "" {
		return fmt.Errorf("expected module@version, got %q", fs.Arg(0))
	}

	ops := &cliClientOps{
		ctx:    ctx,
		base:   strings.TrimRight(*gateway, "/"),
		key:    *verifierKey,
		config: make(map[string][]byte),
		cache:  make(map[string][]byte),
	}
	client := sumdb.NewClient(ops)
	lines, err := client.Lookup(modPath, modVer)
	if err != nil {
		return err
	}
	for _, line := range lines {
		fmt.Println(line)
	}
	return nil
}

type cliClientOps struct {
	ctx  context.Context
	base string
	key  string

	mu     sync.Mutex
	config map[string][]byte
	cache  map[string][]byte
}

func (c *cliClientOps) ReadRemote(path string) ([]byte, error) {
	req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return body, nil
}

func (c *cliClientOps) ReadConfig(file string) ([]byte, error) {
	if file == "key" {
		return []byte(c.key), nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return bytes.Clone(c.config[file]), nil
}

func (c *cliClientOps) WriteConfig(file string, old, new []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	cur := c.config[file]
	if !bytes.Equal(cur, old) {
		return sumdb.ErrWriteConflict
	}
	c.config[file] = bytes.Clone(new)
	return nil
}

func (c *cliClientOps) ReadCache(file string) ([]byte, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if data, ok := c.cache[file]; ok {
		return bytes.Clone(data), nil
	}
	return nil, os.ErrNotExist
}

func (c *cliClientOps) WriteCache(file string, data []byte) {
	c.mu.Lock()
	c.cache[file] = bytes.Clone(data)
	c.mu.Unlock()
}

func (c *cliClientOps) Log(msg string)           {}
func (c *cliClientOps) SecurityError(msg string) { log.Printf("SECURITY ERROR: %s", msg) }
