// Sigstore-iroh mirrors and serves a C2SP tlog-tiles transparency log, by
// default Sigstore's Rekor v2, from a swarm of iroh peers.
//
// Usage:
//
//	sigstore-iroh mirror  [-log url] [-store dir] [-ticket t] [-from-peers]
//	sigstore-iroh serve   [-listen addr] [-store dir] [-ticket t] [-from-peers]
//	sigstore-iroh witness -key file [-store dir] [-ticket t]
//	sigstore-iroh status  [-ticket t]
//	sigstore-iroh search  [-ticket t] <sha256>
//	sigstore-iroh verify  [-ticket t] <bundle.json>
//	sigstore-iroh trustedroot [-listen addr] <trusted_root.json>
//
// Mirror ingests the log, verifies every tile against the checkpoint,
// stores it as iroh blobs, and announces its head and manifest root on the
// log's gossip topic. Serve does the same and also answers the tlog-tiles
// read API on -listen, so an unmodified reader verifies against the local
// gateway exactly as it does against the origin:
//
//	sigstore-iroh serve -store ~/rekor &
//	curl -s http://127.0.0.1:8100/checkpoint
//
// With -from-peers a mirror never contacts the origin: it learns the tree
// from a peer's announcement and fetches every tile through that peer's
// manifest over the iroh blobs protocol. It needs -ticket to name a peer.
//
// Witness cosigns the checkpoints it can prove consistent, with a C2SP
// cosignature/v1 timestamped signature, and rebroadcasts them; that
// timestamp is what lets a reader tell a live log from a frozen one.
// Generate a witness key with -key on a path that does not exist yet.
//
// Status prints the head a peer announced, the manifest root it derived,
// and how long ago each witness cosigned. Search answers the artifact
// digest lookup Rekor v2 dropped, from the index every mirror derives.
// Verify checks the log entries a Sigstore bundle names against the swarm.
// Trustedroot rewrites a Sigstore trusted root to point at a local gateway,
// leaving every key untouched.
//
// By default endpoints bind to IPv6 loopback; pass -bind to serve a
// reachable address.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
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

	"github.com/tmc/go-iroh-experiments/sigstoreiroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

func usage() {
	fmt.Fprint(os.Stderr, `usage:
	sigstore-iroh mirror  [-log url] [-store dir] [-ticket t] [-from-peers]
	sigstore-iroh serve   [-listen addr] [-store dir] [-ticket t] [-from-peers]
	sigstore-iroh witness -key file [-store dir] [-ticket t]
	sigstore-iroh status  [-ticket t]
	sigstore-iroh search  [-ticket t] <sha256>
	sigstore-iroh verify  [-ticket t] <bundle.json>
	sigstore-iroh trustedroot [-listen addr] <trusted_root.json>
`)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("sigstore-iroh: ")
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "mirror":
		err = runMirror(ctx, os.Args[2:], false)
	case "serve":
		err = runMirror(ctx, os.Args[2:], true)
	case "witness":
		err = runWitness(ctx, os.Args[2:])
	case "status":
		err = runStatus(ctx, os.Args[2:])
	case "search":
		err = runSearch(ctx, os.Args[2:])
	case "verify":
		err = runVerify(ctx, os.Args[2:])
	case "trustedroot":
		err = runTrustedRoot(os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

// config is the flag set every swarm subcommand shares: which log, which
// policy, where to keep blobs, and how to reach the swarm.
type config struct {
	origin    string
	key       string
	base      string
	witnesses string
	k         int
	maxAge    time.Duration
	store     string
	ticket    string
	bind      string
	fromPeers bool
	interval  time.Duration
	wait      time.Duration
}

// flags registers the shared flags on fs.
func (c *config) flags(fs *flag.FlagSet) {
	fs.StringVar(&c.origin, "origin", sigstoreiroh.RekorOrigin, "checkpoint origin of the log")
	fs.StringVar(&c.key, "key-log", sigstoreiroh.RekorKey, "verifier key of the log")
	fs.StringVar(&c.base, "log", sigstoreiroh.RekorBase, "HTTP read base of the log")
	fs.StringVar(&c.witnesses, "witnesses", strings.Join(sigstoreiroh.RekorWitnessKeys, ","), "comma-separated witness verifier keys")
	fs.IntVar(&c.k, "k", 1, "witness cosignatures required")
	fs.DurationVar(&c.maxAge, "max-age", 24*time.Hour, "maximum age of the newest witness cosignature (0 to accept any)")
	fs.StringVar(&c.store, "store", "", "directory to keep blobs in (default: memory only)")
	fs.StringVar(&c.ticket, "ticket", "", "ticket of a swarm peer to bootstrap from")
	fs.StringVar(&c.bind, "bind", "[::1]:0", "UDP address to bind")
	fs.DurationVar(&c.interval, "interval", time.Minute, "how often to poll the log for a new checkpoint")
	fs.DurationVar(&c.wait, "wait", 30*time.Second, "how long to wait for a peer announcement")
}

// policy builds the policy the config describes.
func (c *config) policy() (*sigstoreiroh.Policy, error) {
	verifier, err := sigstoreiroh.NewVerifier(c.key)
	if err != nil {
		return nil, err
	}
	var witnesses []note.Verifier
	for _, vkey := range strings.Split(c.witnesses, ",") {
		if vkey = strings.TrimSpace(vkey); vkey == "" {
			continue
		}
		w, err := sigstoreiroh.NewVerifier(vkey)
		if err != nil {
			return nil, err
		}
		witnesses = append(witnesses, w)
	}
	base := c.base
	if c.fromPeers {
		base = ""
	}
	return sigstoreiroh.NewPolicy(sigstoreiroh.Log{Origin: c.origin, Base: base, Verifier: verifier}, witnesses, c.k, c.maxAge)
}

// peers returns the swarm peers the ticket names.
func (c *config) peers() ([]netaddr.EndpointAddr, error) {
	if c.ticket == "" {
		return nil, nil
	}
	addr, err := endpointticket.Decode(c.ticket)
	if err != nil {
		return nil, fmt.Errorf("parse ticket: %w", err)
	}
	return []netaddr.EndpointAddr{addr}, nil
}

// A node is one process on the swarm: an iroh endpoint serving its mirror's
// blobs, joined to the log's gossip topic.
type node struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
	topic  *gossip.Topic
	mirror *sigstoreiroh.Mirror
	peers  []netaddr.EndpointAddr
}

// dial returns a blob getter reading from the swarm peers.
func (n *node) dial() tlogiroh.BlobGetter {
	return tlogiroh.DialBlobGetter(n.ep, n.peers[0])
}

// ticket returns the ticket that joins this node's swarm.
func (n *node) ticket() string {
	return endpointticket.Encode(netaddr.NewEndpointAddr(n.ep.ID()).WithIP(n.ep.LocalAddr()))
}

func (n *node) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if n.topic != nil {
		_ = n.topic.Close()
	}
	_ = n.router.Shutdown(ctx)
	n.gossip.Shutdown(ctx)
	_ = n.ep.Shutdown(ctx)
}

// join builds a mirror and brings up its node on the log's gossip topic.
func join(ctx context.Context, c *config) (*node, error) {
	policy, err := c.policy()
	if err != nil {
		return nil, err
	}
	store, err := openStore(c.store)
	if err != nil {
		return nil, err
	}
	mirror, err := sigstoreiroh.NewMirror(policy, store)
	if err != nil {
		return nil, err
	}
	peers, err := c.peers()
	if err != nil {
		return nil, err
	}
	addr, err := netip.ParseAddrPort(c.bind)
	if err != nil {
		return nil, fmt.Errorf("parse bind address %q: %w", c.bind, err)
	}
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(addr))
	if err != nil {
		return nil, fmt.Errorf("bind endpoint: %w", err)
	}
	gg := gossip.NewGossip(ep)
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{
		gossip.ALPN: gg.Handler(),
		blobs.ALPN:  blobStreamHandler{store: mirror.Blobs()},
	}, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		return nil, fmt.Errorf("new router: %w", err)
	}
	n := &node{ep: ep, gossip: gg, router: router, mirror: mirror, peers: peers}
	topic, err := gg.Subscribe(ctx, policy.Log().Topic(), peers)
	if err != nil {
		n.close()
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	n.topic = topic
	return n, nil
}

// openStore returns the blob store to run with: on disk under dir, or in
// memory when dir is empty.
func openStore(dir string) (blobs.Store, error) {
	if dir == "" {
		store, err := blobs.NewMemStore()
		if err != nil {
			return nil, fmt.Errorf("new blob store: %w", err)
		}
		return store, nil
	}
	store, err := blobs.NewFSStore(filepath.Join(dir, "blobs"))
	if err != nil {
		return nil, fmt.Errorf("open blob store: %w", err)
	}
	return store, nil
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

// An event is what a subscriber does something about: a peer's
// announcement, or a new neighbor that has not heard ours yet.
type event struct {
	announcement *sigstoreiroh.Announcement
	neighbor     bool
}

// events forwards the topic events a swarm member acts on. A NeighborUp is
// forwarded because a peer that just joined has heard nothing: without a
// re-announcement it would wait a whole poll interval to learn the head.
func events(ctx context.Context, topic *gossip.Topic) <-chan event {
	out := make(chan event, 8)
	go func() {
		defer close(out)
		for ev, err := range topic.Events() {
			if err != nil {
				continue
			}
			var e event
			switch ev.Kind {
			case gossip.NeighborUp:
				e.neighbor = true
			case gossip.Received:
				var a sigstoreiroh.Announcement
				if a.UnmarshalBinary(ev.Content) != nil {
					continue
				}
				e.announcement = &a
			default:
				continue
			}
			select {
			case out <- e:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// runMirror ingests the log and, when gateway is true, also serves the
// tlog-tiles read API.
func runMirror(ctx context.Context, args []string, gateway bool) error {
	name := "mirror"
	if gateway {
		name = "serve"
	}
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	var c config
	c.flags(fs)
	fs.BoolVar(&c.fromPeers, "from-peers", false, "ingest from swarm peers only, never from the origin")
	listen := fs.String("listen", "127.0.0.1:8100", "address to serve the tlog-tiles read API on")
	fs.Parse(args)
	if c.fromPeers && c.ticket == "" {
		return errors.New("-from-peers needs -ticket to name a peer to fetch from")
	}

	n, err := join(ctx, &c)
	if err != nil {
		return err
	}
	defer n.close()
	fmt.Printf("mirroring %s\n", c.origin)
	fmt.Printf("  iroh endpoint: %v\n", n.ep.ID())
	fmt.Printf("  swarm ticket: %s\n", n.ticket())

	var server *http.Server
	errc := make(chan error, 1)
	if gateway {
		server = &http.Server{
			Addr:        *listen,
			Handler:     &sigstoreiroh.Gateway{Mirror: n.mirror, Logf: log.Printf},
			BaseContext: func(net.Listener) context.Context { return ctx },
		}
		fmt.Printf("  tlog-tiles read API: http://%s\n", *listen)
		go func() { errc <- server.ListenAndServe() }()
	}

	updates := events(ctx, n.topic)
	tick := time.NewTicker(c.interval)
	defer tick.Stop()
	announce := func() {
		if err := n.mirror.Announce(ctx, n.topic); err != nil && !errors.Is(err, tlogiroh.ErrNoCheckpoint) {
			log.Printf("announce: %v", err)
		}
	}
	update := func(a *sigstoreiroh.Announcement) {
		status, err := n.update(ctx, &c, a)
		if err != nil {
			log.Print(err)
			return
		}
		report(status)
		announce()
	}
	if !c.fromPeers {
		update(nil)
	}
	for {
		select {
		case <-ctx.Done():
			if server != nil {
				shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return server.Shutdown(shutdown)
			}
			return ctx.Err()
		case err := <-errc:
			return err
		case <-tick.C:
			if c.fromPeers {
				announce()
				continue
			}
			update(nil)
		case e := <-updates:
			if e.neighbor {
				announce()
				continue
			}
			update(e.announcement)
		}
	}
}

// update ingests one checkpoint: the announced one when a is non-nil and
// the mirror reads from peers, otherwise the origin's current one.
func (n *node) update(ctx context.Context, c *config, a *sigstoreiroh.Announcement) (sigstoreiroh.Status, error) {
	if !c.fromPeers {
		if a != nil {
			return n.mirror.Ingest(ctx, sigstoreiroh.HTTPFetcher{Base: c.base}, a.Note)
		}
		return n.mirror.Update(ctx, sigstoreiroh.HTTPFetcher{Base: c.base})
	}
	if a == nil {
		return sigstoreiroh.Status{}, errors.New("waiting for a peer announcement")
	}
	cp, err := sigstoreiroh.ParseCheckpoint(noteText(a.Note))
	if err != nil {
		return sigstoreiroh.Status{}, err
	}
	index, err := sigstoreiroh.OpenIndex(ctx, n.dial(), a.Manifest, cp.Tree.N)
	if err != nil {
		return sigstoreiroh.Status{}, err
	}
	return n.mirror.Ingest(ctx, index, a.Note)
}

// noteText returns the text of a signed note, without its signature lines.
func noteText(msg []byte) []byte {
	if i := strings.Index(string(msg), "\n\n"); i >= 0 {
		return msg[:i+1]
	}
	return msg
}

// report prints one line per accepted head.
func report(s sigstoreiroh.Status) {
	fresh := "stale"
	switch {
	case len(s.Cosigners) == 0:
		fresh = "unwitnessed"
	case s.Fresh:
		fresh = "fresh"
	}
	fmt.Printf("size %d root %v manifest %v (%s, %d cosignatures)\n", s.Size, s.Root, s.Manifest, fresh, len(s.Cosigners))
}

// runWitness cosigns the checkpoints it can prove consistent.
func runWitness(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("witness", flag.ExitOnError)
	var c config
	c.flags(fs)
	keyFile := fs.String("key", "", "file holding the cosigner key, generated if absent (required)")
	name := fs.String("name", "witness.local", "witness key name, used when generating a key")
	fs.Parse(args)
	if *keyFile == "" {
		return errors.New("witness: -key is required")
	}
	cosigner, vkey, err := cosignerKey(*keyFile, *name)
	if err != nil {
		return err
	}
	// A witness verifies the log itself, so it needs no cosignatures of
	// its own to accept a checkpoint for mirroring.
	c.k, c.maxAge = 0, 0
	n, err := join(ctx, &c)
	if err != nil {
		return err
	}
	defer n.close()
	witness := sigstoreiroh.NewWitness(cosigner, n.mirror)
	fmt.Printf("witnessing %s\n", c.origin)
	fmt.Printf("  witness key: %s\n", vkey)
	fmt.Printf("  swarm ticket: %s\n", n.ticket())

	updates := events(ctx, n.topic)
	tick := time.NewTicker(c.interval)
	defer tick.Stop()
	cosign := func(msg []byte, manifest blobs.Hash) {
		if _, err := n.mirror.Ingest(ctx, sigstoreiroh.HTTPFetcher{Base: c.base}, msg); err != nil {
			log.Printf("mirror: %v", err)
			return
		}
		cosigned, err := witness.Cosign(ctx, msg)
		if err != nil {
			log.Printf("cosign: %v", err)
			return
		}
		data, err := sigstoreiroh.Announcement{Note: cosigned, Manifest: manifest}.MarshalBinary()
		if err != nil {
			log.Print(err)
			return
		}
		if err := n.topic.Broadcast(ctx, data); err != nil {
			log.Printf("broadcast: %v", err)
			return
		}
		head, _ := witness.Head()
		fmt.Printf("cosigned size %d\n", head.Tree.N)
	}
	poll := func() {
		msg, err := sigstoreiroh.HTTPFetcher{Base: c.base}.Fetch(ctx, "checkpoint")
		if err != nil {
			log.Print(err)
			return
		}
		status, err := n.mirror.Status()
		if err != nil && !errors.Is(err, tlogiroh.ErrNoCheckpoint) {
			log.Print(err)
			return
		}
		cosign(msg, status.Manifest)
	}
	poll()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
			poll()
		case e := <-updates:
			if e.announcement != nil {
				cosign(e.announcement.Note, e.announcement.Manifest)
			}
		}
	}
}

// cosignerKey loads the cosigner key from path, generating and storing one
// if the file does not exist.
func cosignerKey(path, name string) (*sigstoreiroh.Cosigner, string, error) {
	data, err := os.ReadFile(path)
	if err == nil {
		skey := strings.TrimSpace(string(data))
		c, err := sigstoreiroh.NewCosigner(skey)
		if err != nil {
			return nil, "", err
		}
		return c, "", nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}
	skey, vkey, err := sigstoreiroh.GenerateCosignerKey(rand.Reader, name)
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(path, []byte(skey+"\n"), 0o600); err != nil {
		return nil, "", fmt.Errorf("write %s: %w", path, err)
	}
	c, err := sigstoreiroh.NewCosigner(skey)
	if err != nil {
		return nil, "", err
	}
	return c, vkey, nil
}
