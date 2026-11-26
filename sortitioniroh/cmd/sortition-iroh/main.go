// Sortition-iroh runs the roles of a sortitioniroh beacon over real iroh
// endpoints.
//
// Usage:
//
//	sortition-iroh authority -key <file> [-beacon <name>] [-store <dir>] [-bind <addr>]
//	sortition-iroh enroll    -ticket <t> -authority-key <file> <endpoint-id>
//	sortition-iroh epoch     -ticket <t> -authority-key <file> [-deadline <d>] [-anchor <hash>]
//	sortition-iroh member    -ticket <t> -key <file> [-purpose <p>] [-required <k>] [-bind <addr>]
//	sortition-iroh select    -ticket <t> -epoch <n> [-purpose <p>] [-required <k>] [-bind <addr>]
//	sortition-iroh audit     -ticket <t> -epoch <n> [-bind <addr>]
//
// The authority serves the roster doc, the record blobs, and the audit log,
// and prints a doc ticket. It is a roster member itself, since whoever
// finalizes a transcript must be one. Everything a reader needs beyond the
// ticket — the authority's endpoint key, the beacon name, and where the log
// lives — is written in the doc, so the ticket is the only thing to pass
// around.
//
// Enroll and epoch are the authority's write commands. They hold the authority
// key, build and sign the record themselves, and hand it to the running
// authority over ALPN sortitioniroh/admin/1, which accepts only records its own
// key signed. The doc stays single writer.
//
// Member runs the per-epoch protocol: it publishes a VRF output for every
// epoch the authority opens, collects everyone else's, and prints the
// transcript and the committee drawn for a purpose. Select prints the
// committee for a past epoch and audit recomputes an epoch from the log alone.
//
// Endpoint keys are read from a file holding a hex seed, created on first use.
// The audit log's note key is generated and printed unless -store names a
// directory to keep it in. By default endpoints bind to IPv6 loopback; pass
// -bind to serve a reachable address.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"maps"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/sortitioniroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

func usage() {
	fmt.Fprintf(os.Stderr, `usage:
	sortition-iroh authority -key <file> [-beacon <name>] [-store <dir>] [-bind <addr>]
	sortition-iroh enroll    -ticket <t> -authority-key <file> <endpoint-id>
	sortition-iroh epoch     -ticket <t> -authority-key <file> [-deadline <d>] [-anchor <hash>]
	sortition-iroh member    -ticket <t> -key <file> [-purpose <p>] [-required <k>] [-bind <addr>]
	sortition-iroh select    -ticket <t> -epoch <n> [-purpose <p>] [-required <k>] [-bind <addr>]
	sortition-iroh audit     -ticket <t> -epoch <n> [-bind <addr>]
`)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("sortition-iroh: ")
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "authority":
		err = runAuthority(ctx, os.Args[2:])
	case "enroll":
		err = runEnroll(ctx, os.Args[2:])
	case "epoch":
		err = runEpoch(ctx, os.Args[2:])
	case "member":
		err = runMember(ctx, os.Args[2:])
	case "select":
		err = runSelect(ctx, os.Args[2:])
	case "audit":
		err = runAudit(ctx, os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

// adminALPN carries pre-signed roster records to the running authority.
const adminALPN = "sortitioniroh/admin/1"

// Admin request types. One type byte precedes one canonical record.
const (
	adminEntry = 0x01
	adminEpoch = 0x02
)

// A node is one iroh endpoint with gossip registered plus any extra protocol
// handlers.
type node struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func bindNode(ctx context.Context, sk key.SecretKey, bind string, extra map[string]iroh.ProtocolHandler) (*node, error) {
	addr, err := netip.ParseAddrPort(bind)
	if err != nil {
		return nil, fmt.Errorf("parse bind address %q: %w", bind, err)
	}
	opts := []iroh.Option{iroh.WithBindAddr(addr)}
	if !sk.IsZero() {
		opts = append(opts, iroh.WithSecretKey(sk))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("bind endpoint: %w", err)
	}
	gg := gossip.NewGossip(ep)
	handlers := map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}
	maps.Copy(handlers, extra)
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

// multiStore serves blobs from several stores, trying each in turn. The
// authority keeps roster records and log content in separate stores.
type multiStore []blobs.Store

func (m multiStore) Open(ctx context.Context, hash blobs.Hash) (blobs.Blob, error) {
	var err error
	for _, store := range m {
		blob, storeErr := store.Open(ctx, hash)
		if storeErr == nil {
			return blob, nil
		}
		err = storeErr
	}
	return nil, err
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

// adminHandler applies records the authority key signed. Anyone may connect;
// only the authority's own signature makes a record acceptable. Each accepted
// epoch header is announced on opened, so the authority runs the epoch it just
// opened like any other member.
type adminHandler struct {
	authority *sortitioniroh.Authority
	opened    chan sortitioniroh.EpochHeader
}

func (h adminHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	s, err := conn.AcceptStream(ctx)
	if err != nil {
		return fmt.Errorf("accept admin stream: %w", err)
	}
	defer s.Close()
	req, err := io.ReadAll(io.LimitReader(s, 1<<20))
	if err != nil {
		return fmt.Errorf("read admin request: %w", err)
	}
	reply := "ok"
	if err := h.apply(req); err != nil {
		reply = "error: " + err.Error()
	}
	if _, err := io.WriteString(s, reply); err != nil {
		return fmt.Errorf("write admin reply: %w", err)
	}
	return nil
}

func (h adminHandler) apply(req []byte) error {
	if len(req) < 2 {
		return errors.New("empty admin request")
	}
	switch req[0] {
	case adminEntry:
		entry, err := sortitioniroh.ParseRosterEntry(req[1:])
		if err != nil {
			return err
		}
		if err := h.authority.PutEntry(entry); err != nil {
			return err
		}
		log.Printf("enrolled %s", entry.NodeID)
		return nil
	case adminEpoch:
		header, err := sortitioniroh.ParseEpochHeader(req[1:])
		if err != nil {
			return err
		}
		if err := h.authority.PutEpoch(header); err != nil {
			return err
		}
		log.Printf("opened epoch %d, deadline %s", header.Epoch, time.UnixMicro(int64(header.Deadline)).Format(time.RFC3339))
		select {
		case h.opened <- header:
		default:
		}
		return nil
	}
	return fmt.Errorf("unknown admin request type %#x", req[0])
}

// admin sends one pre-signed record to the authority and reports its reply.
func admin(ctx context.Context, ep *iroh.Endpoint, addr netaddr.EndpointAddr, kind byte, record []byte) error {
	conn, err := ep.Connect(ctx, addr, adminALPN)
	if err != nil {
		return fmt.Errorf("connect to authority: %w", err)
	}
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open admin stream: %w", err)
	}
	defer s.Close()
	if _, err := s.Write(append([]byte{kind}, record...)); err != nil {
		return fmt.Errorf("write admin request: %w", err)
	}
	if err := s.Close(); err != nil {
		return fmt.Errorf("close admin request: %w", err)
	}
	reply, err := io.ReadAll(io.LimitReader(s, 1<<16))
	if err != nil {
		return fmt.Errorf("read admin reply: %w", err)
	}
	if string(reply) != "ok" {
		return fmt.Errorf("authority refused the record: %s", reply)
	}
	return nil
}

// endpointKey reads the hex seed in path, creating a new key there if the file
// does not exist.
func endpointKey(path string) (key.SecretKey, error) {
	if path == "" {
		return key.SecretKey{}, errors.New("-key is required")
	}
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		sk, err := key.ParseSecretKey(strings.TrimSpace(string(data)))
		if err != nil {
			return key.SecretKey{}, fmt.Errorf("parse key file %s: %w", path, err)
		}
		return sk, nil
	case !errors.Is(err, os.ErrNotExist):
		return key.SecretKey{}, fmt.Errorf("read key file %s: %w", path, err)
	}
	sk, err := key.GenerateSecretKey()
	if err != nil {
		return key.SecretKey{}, err
	}
	seed := sk.Bytes()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return key.SecretKey{}, fmt.Errorf("write key file %s: %w", path, err)
	}
	fmt.Printf("generated endpoint key %s in %s\n", sk.Public().EndpointID(), path)
	return sk, nil
}

// logSigner returns the audit log's note signer and its verifier key, keeping
// both in dir when one is given. The pair is stored together because the
// verifier key cannot be recovered from a note.Signer.
func logSigner(dir, origin string) (note.Signer, string, error) {
	var path string
	if dir != "" {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, "", fmt.Errorf("create store %s: %w", dir, err)
		}
		path = filepath.Join(dir, "log.key")
		if data, err := os.ReadFile(path); err == nil {
			skey, vkey, ok := strings.Cut(strings.TrimSpace(string(data)), "\n")
			if !ok {
				return nil, "", fmt.Errorf("log key file %s holds no verifier key", path)
			}
			signer, err := note.NewSigner(skey)
			if err != nil {
				return nil, "", fmt.Errorf("parse log key %s: %w", path, err)
			}
			return signer, vkey, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("read log key %s: %w", path, err)
		}
	}
	skey, vkey, err := note.GenerateKey(rand.Reader, origin)
	if err != nil {
		return nil, "", fmt.Errorf("generate log key: %w", err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		return nil, "", err
	}
	if path != "" {
		if err := os.WriteFile(path, []byte(skey+"\n"+vkey+"\n"), 0o600); err != nil {
			return nil, "", fmt.Errorf("write log key %s: %w", path, err)
		}
	}
	return signer, vkey, nil
}

func runAuthority(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("authority", flag.ExitOnError)
	keyPath := fs.String("key", "", "endpoint key file (created if absent)")
	beaconID := fs.String("beacon", "beacon", "beacon name")
	store := fs.String("store", "", "directory holding the audit log key")
	purpose := fs.String("purpose", "witness", "committee purpose to draw and record")
	required := fs.Int("required", 3, "committee size to draw and record")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	sk, err := endpointKey(*keyPath)
	if err != nil {
		return err
	}
	signer, logKey, err := logSigner(*store, sortitioniroh.LogOrigin(*beaconID))
	if err != nil {
		return err
	}
	authority, err := sortitioniroh.NewAuthority(sk, *beaconID, signer, logKey)
	if err != nil {
		return err
	}
	if _, err := authority.Enroll(sortitioniroh.NewNodeID(authority.ID()), 1); err != nil {
		return err
	}
	content := multiStore{authority.Blobs(), authority.Log().Blobs()}
	opened := make(chan sortitioniroh.EpochHeader, 8)
	n, err := bindNode(ctx, sk, *bind, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: content},
		docs.ALPN: &docs.Handler{
			Store:     authority.Doc(),
			BlobStore: content,
			Allow: func(namespace docs.NamespaceID, _ key.EndpointID) bool {
				return namespace == authority.Namespace() || namespace == authority.Log().Namespace()
			},
		},
		adminALPN:  adminHandler{authority: authority, opened: opened},
	})
	if err != nil {
		return err
	}
	defer n.shutdown()

	// The authority runs the beacon like any other member, and records each
	// finished epoch in the audit log. Members bootstrap their gossip from it.
	beacon := sortitioniroh.NewNode(n.ep, n.gossip, authority.Source())
	defer beacon.Close()
	if err := beacon.Join(ctx, *beaconID, nil); err != nil {
		return err
	}
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case header := <-opened:
				if err := recordEpoch(ctx, authority, beacon, header, *purpose, *required); err != nil && ctx.Err() == nil {
					log.Printf("epoch %d: %v", header.Epoch, err)
				}
			}
		}
	}()

	ticket := authority.Ticket([]netaddr.EndpointAddr{n.addr()})
	fmt.Printf("serving beacon %q at %v\n", *beaconID, n.ep.LocalAddr())
	fmt.Printf("  authority: %s\n", authority.ID())
	fmt.Printf("  ticket:    %s\n", ticket)
	fmt.Printf("\nenroll a member:\n")
	fmt.Printf("  sortition-iroh enroll -ticket %s -authority-key %s <endpoint-id>\n", ticket, *keyPath)
	fmt.Printf("\nopen an epoch:\n")
	fmt.Printf("  sortition-iroh epoch -ticket %s -authority-key %s -deadline 30s\n", ticket, *keyPath)
	fmt.Printf("\nrun a member:\n")
	fmt.Printf("  sortition-iroh member -ticket %s -key member.key\n", ticket)
	<-ctx.Done()
	return ctx.Err()
}

// recordEpoch runs one epoch as a member and appends it to the audit log: the
// outputs, the transcript, and the committee drawn from it, which is what an
// auditor recomputes.
func recordEpoch(ctx context.Context, authority *sortitioniroh.Authority, n *sortitioniroh.Node, header sortitioniroh.EpochHeader, purpose string, required int) error {
	if err := n.Participate(ctx, header); err != nil {
		return err
	}
	transcript, err := n.Collect(ctx, header)
	if err != nil {
		return err
	}
	printTranscript(transcript)
	var selections []sortitioniroh.Selection
	request, _, err := sortitioniroh.Request(transcript, purpose, required, nil)
	if err == nil {
		committee, err := sortitioniroh.Select(transcript, request, sortitioniroh.Candidates(transcript, nil))
		if err == nil {
			printCommittee(purpose, committee)
			selections = append(selections, sortitioniroh.Selection{Request: request, Result: committee})
		} else {
			log.Printf("epoch %d: committee %q: %v", header.Epoch, purpose, err)
		}
	}
	return authority.Record(ctx, transcript, n.Evidence(header.Epoch), selections)
}

// reader is the read-side plumbing shared by every command but authority: a
// bound endpoint, a replica of the roster doc, and the beacon it describes.
type reader struct {
	node   *node
	ticket docs.DocTicket
	addr   netaddr.EndpointAddr
	doc    *docs.MemoryStore
	src    sortitioniroh.DocSource
	info   sortitioniroh.BeaconInfo
}

// open parses the ticket, binds an endpoint, and syncs the roster doc until it
// holds the beacon description.
func open(ctx context.Context, sk key.SecretKey, ticketStr, bind string) (*reader, error) {
	if ticketStr == "" {
		return nil, errors.New("-ticket is required")
	}
	ticket, err := docs.ParseTicket(ticketStr)
	if err != nil {
		return nil, fmt.Errorf("parse ticket: %w", err)
	}
	nodes := ticket.Nodes()
	if len(nodes) == 0 {
		return nil, errors.New("ticket lists no nodes")
	}
	n, err := bindNode(ctx, sk, bind, nil)
	if err != nil {
		return nil, err
	}
	r := &reader{node: n, ticket: ticket, addr: nodes[0], doc: docs.NewMemoryStore()}
	r.src = sortitioniroh.DocSource{
		Doc:       r.doc,
		Namespace: ticket.Capability().NamespaceID(),
		Get:       tlogiroh.DialBlobGetter(n.ep, r.addr),
	}
	if err := r.wait(ctx); err != nil {
		n.shutdown()
		return nil, err
	}
	return r, nil
}

// wait syncs until the roster doc names its beacon. The doc is single writer,
// so any entry names the authority's doc author.
func (r *reader) wait(ctx context.Context) error {
	waited := false
	for {
		err := r.sync(ctx)
		if err == nil {
			for _, entry := range r.doc.Entries() {
				if entry.Entry.Namespace() == r.src.Namespace {
					r.src.Author = entry.Entry.Author()
					break
				}
			}
			if r.src.Author != (docs.AuthorID{}) {
				if r.info, err = r.src.Info(ctx); err == nil {
					r.src.Authority, err = r.info.Authority.EndpointID()
				}
			} else {
				err = errors.New("roster doc is empty")
			}
		}
		if err == nil {
			return nil
		}
		if !waited {
			waited = true
			fmt.Printf("waiting for the roster doc (%v)\n", err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func (r *reader) sync(ctx context.Context) error {
	_, err := docs.Sync(ctx, r.node.ep, r.addr, r.src.Namespace, r.doc, nil, docs.DefaultSyncConfig())
	return err
}

// logSource syncs the audit log's namespace and returns a source reading it.
func (r *reader) logSource(ctx context.Context) (tlogiroh.Source, error) {
	namespace, err := docs.NewNamespaceID(r.info.LogNamespace)
	if err != nil {
		return tlogiroh.Source{}, fmt.Errorf("beacon names a bad log namespace: %w", err)
	}
	author, err := docs.NewAuthorID(r.info.LogAuthor)
	if err != nil {
		return tlogiroh.Source{}, fmt.Errorf("beacon names a bad log author: %w", err)
	}
	if _, err := docs.Sync(ctx, r.node.ep, r.addr, namespace, r.doc, nil, docs.DefaultSyncConfig()); err != nil {
		return tlogiroh.Source{}, fmt.Errorf("sync audit log: %w", err)
	}
	return tlogiroh.Source{Doc: r.doc, Namespace: namespace, Author: author, Get: r.src.Get}, nil
}

// checkpoint returns the audit log's latest signed checkpoint note, which an
// epoch header anchors to. No member can predict it, so an epoch anchored to
// it cannot be steered by withholding an output.
func (r *reader) checkpoint(ctx context.Context) ([]byte, error) {
	client, err := r.client(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := client.Sync(ctx); err != nil {
		return nil, err
	}
	return client.HeadNote(), nil
}

// entries reads every audit log entry, each verified for inclusion under the
// log's signed checkpoint. The log operator key comes from the roster doc,
// which the ticket vouches for.
func (r *reader) entries(ctx context.Context) ([][]byte, error) {
	client, err := r.client(ctx)
	if err != nil {
		return nil, err
	}
	head, err := client.Sync(ctx)
	if err != nil {
		return nil, fmt.Errorf("sync audit log: %w", err)
	}
	var out [][]byte
	for i := range head.Tree.N {
		entry, err := client.Entry(ctx, i)
		if err != nil {
			return nil, fmt.Errorf("read log entry %d: %w", i, err)
		}
		out = append(out, entry)
	}
	return out, nil
}

// client returns a tlogiroh client reading the audit log this beacon names.
func (r *reader) client(ctx context.Context) (*tlogiroh.Client, error) {
	src, err := r.logSource(ctx)
	if err != nil {
		return nil, err
	}
	verifier, err := note.NewVerifier(r.info.LogKey)
	if err != nil {
		return nil, fmt.Errorf("parse log key: %w", err)
	}
	policy, err := tlogiroh.NewPolicy(r.info.LogOrigin, verifier, nil, 0)
	if err != nil {
		return nil, err
	}
	return tlogiroh.NewClient(policy, src), nil
}

func runEnroll(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("enroll", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the authority")
	keyPath := fs.String("authority-key", "", "authority endpoint key file")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("enroll takes one endpoint id")
	}
	authorityKey, err := endpointKey(*keyPath)
	if err != nil {
		return err
	}
	id, err := key.ParseEndpointID(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("parse endpoint id: %w", err)
	}
	r, err := open(ctx, key.SecretKey{}, *ticket, *bind)
	if err != nil {
		return err
	}
	defer r.node.shutdown()
	since := uint64(1)
	if header, err := r.src.LatestEpoch(ctx); err == nil {
		since = header.Epoch + 1
	}
	entry := sortitioniroh.NewRosterEntry(authorityKey, sortitioniroh.NewNodeID(id), since)
	if err := admin(ctx, r.node.ep, r.addr, adminEntry, entry.Canonical()); err != nil {
		return err
	}
	fmt.Printf("enrolled %s from epoch %d\n", id, since)
	return nil
}

func runEpoch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("epoch", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the authority")
	keyPath := fs.String("authority-key", "", "authority endpoint key file")
	deadline := fs.Duration("deadline", 30*time.Second, "how long members have to publish")
	anchorHex := fs.String("anchor", "", "hex digest anchoring the epoch (default: the latest log checkpoint)")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	authorityKey, err := endpointKey(*keyPath)
	if err != nil {
		return err
	}
	r, err := open(ctx, key.SecretKey{}, *ticket, *bind)
	if err != nil {
		return err
	}
	defer r.node.shutdown()
	roster, err := r.src.Roster(ctx)
	if err != nil {
		return err
	}
	var anchor sortitioniroh.Digest
	if *anchorHex != "" {
		b, err := hex.DecodeString(*anchorHex)
		if err != nil || len(b) != len(anchor) {
			return fmt.Errorf("parse anchor: want %d hex bytes", len(anchor))
		}
		copy(anchor[:], b)
	} else if head, err := r.checkpoint(ctx); err == nil {
		anchor = sortitioniroh.Digest(sha256.Sum256(head))
	}
	epoch := uint64(1)
	if header, err := r.src.LatestEpoch(ctx); err == nil {
		epoch = header.Epoch + 1
	}
	header := sortitioniroh.NewEpochHeader(authorityKey, epoch, roster, r.info.BeaconID, time.Now().Add(*deadline), anchor)
	if err := admin(ctx, r.node.ep, r.addr, adminEpoch, header.Canonical()); err != nil {
		return err
	}
	fmt.Printf("opened epoch %d over %d members, deadline in %v\n", epoch, roster.Len(), *deadline)
	return nil
}

func runMember(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("member", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the authority")
	keyPath := fs.String("key", "", "endpoint key file (created if absent)")
	purpose := fs.String("purpose", "witness", "committee purpose to print")
	required := fs.Int("required", 3, "committee size to print")
	poll := fs.Duration("poll", 2*time.Second, "how often to look for a new epoch")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	sk, err := endpointKey(*keyPath)
	if err != nil {
		return err
	}
	r, err := open(ctx, sk, *ticket, *bind)
	if err != nil {
		return err
	}
	defer r.node.shutdown()
	n := sortitioniroh.NewNode(r.node.ep, r.node.gossip, r.src)
	defer n.Close()
	if err := n.Join(ctx, r.info.BeaconID, r.ticket.Nodes()); err != nil {
		return err
	}
	fmt.Printf("member %s on beacon %q\n", n.ID(), r.info.BeaconID)

	var last uint64
	for {
		if err := r.sync(ctx); err == nil {
			header, err := r.src.LatestEpoch(ctx)
			if err == nil && header.Epoch > last {
				last = header.Epoch
				if err := runEpochRound(ctx, n, header, *purpose, *required); err != nil {
					log.Printf("epoch %d: %v", header.Epoch, err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*poll):
		}
	}
}

// runEpochRound publishes an output, collects the epoch, and prints the
// committee it draws.
func runEpochRound(ctx context.Context, n *sortitioniroh.Node, header sortitioniroh.EpochHeader, purpose string, required int) error {
	if err := n.Participate(ctx, header); err != nil {
		return err
	}
	fmt.Printf("epoch %d: published, collecting until %s\n", header.Epoch, time.UnixMicro(int64(header.Deadline)).Format(time.RFC3339))
	transcript, err := n.Collect(ctx, header)
	if err != nil {
		return err
	}
	printTranscript(transcript)
	committee, err := sortitioniroh.Committee(transcript, purpose, required, nil)
	if err != nil {
		fmt.Printf("  committee %q: %v\n", purpose, err)
		return nil
	}
	printCommittee(purpose, committee)
	return nil
}

func printTranscript(t sortitioniroh.Transcript) {
	fmt.Printf("epoch %d: transcript %s seed %s\n", t.Epoch, t.EpochDigest(), t.Seed)
	for _, m := range t.Members {
		fmt.Printf("  %s %s\n", m.NodeID, m.Status)
	}
}

func printCommittee(purpose string, res sortitioniroh.SelectionResult) {
	fmt.Printf("  committee %q:\n", purpose)
	for _, node := range res.Selected {
		fmt.Printf("    %s\n", node)
	}
}

func runSelect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("select", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the authority")
	epoch := fs.Uint64("epoch", 0, "epoch to draw from")
	purpose := fs.String("purpose", "witness", "committee purpose")
	required := fs.Int("required", 3, "committee size")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if *epoch == 0 {
		return errors.New("-epoch is required")
	}
	r, err := open(ctx, key.SecretKey{}, *ticket, *bind)
	if err != nil {
		return err
	}
	defer r.node.shutdown()
	roster, err := r.src.Roster(ctx)
	if err != nil {
		return err
	}
	entries, err := r.entries(ctx)
	if err != nil {
		return err
	}
	recorded, err := sortitioniroh.Audit(roster, *epoch, entries)
	if err != nil {
		return err
	}
	committee, err := sortitioniroh.Committee(recorded.Transcript, *purpose, *required, nil)
	if err != nil {
		return err
	}
	printCommittee(*purpose, committee)
	return nil
}

func runAudit(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("audit", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the authority")
	epoch := fs.Uint64("epoch", 0, "epoch to recompute")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if *epoch == 0 {
		return errors.New("-epoch is required")
	}
	r, err := open(ctx, key.SecretKey{}, *ticket, *bind)
	if err != nil {
		return err
	}
	defer r.node.shutdown()
	roster, err := r.src.Roster(ctx)
	if err != nil {
		return err
	}
	entries, err := r.entries(ctx)
	if err != nil {
		return err
	}
	recorded, err := sortitioniroh.Audit(roster, *epoch, entries)
	if err != nil {
		return err
	}
	fmt.Printf("epoch %d recomputed from %d log entries\n", *epoch, len(entries))
	printTranscript(recorded.Transcript)
	fmt.Printf("  outputs: %d\n", len(recorded.Outputs))
	for _, s := range recorded.Selections {
		printCommittee(s.Request.Purpose, s.Result)
	}
	return nil
}
