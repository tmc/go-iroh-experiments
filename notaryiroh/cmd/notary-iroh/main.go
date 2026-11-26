// Notary-iroh replicates the macOS code-signing, notarization, and
// Gatekeeper tools as peers of one iroh swarm. Each subcommand is the
// counterpart of an Apple tool.
//
// Usage:
//
//	notary-iroh keygen   -key <file>
//	notary-iroh operator -origin <name> -policy <file> -ticket-file <file> [-notary <pub>]... [-notary-k <n>] [-witness <vkey>]... [-witness-k <n>] [-bind <addr>]
//	notary-iroh notary   -ticket <t> -policy <file> -key <file> [-denylist <file>] [-bind <addr>]
//	notary-iroh codesign -key <file> <file>
//	notary-iroh notarize -ticket <t> -policy <file> -key <file> [-cache <dir>] [-bind <addr>] <file>
//	notary-iroh staple   [-cache <dir>] <file>
//	notary-iroh assess   [-ticket <t>] -policy <file> [-head <file>] [-bind <addr>] <file>
//	notary-iroh revoke   -ticket <t> -policy <file> -key <file> [-reason <text>] [-bind <addr>] <cdhash>
//	notary-iroh log      -ticket <t> -policy <file> [-bind <addr>]
//
// Codesign computes a file's cdhash — read from the Mach-O CodeDirectory
// when there is one, exactly as Apple computes it, else the SHA-256 of the
// file — and writes a detached developer signature as <file>.sig. Notarize
// submits the bytes to the notary swarm and waits for the log to record K
// allow verdicts, caching the resulting ticket. Staple writes the cached
// ticket to <file>.ticket. Assess is Gatekeeper: it recomputes the
// identity, verifies the signature, the log checkpoint, the inclusion
// proofs, the notary verdicts, and the absence of a revocation, printing
// one line per check and exiting non-zero on the first failure.
//
// Notary runs one of the N independent notaries; revoke floods a signed
// revocation the way an XProtect update withdraws trust; log tails the
// transparency log; operator runs it.
//
// Keygen and operator exist because the roles need keys and a log before
// any of the Apple-named tools can run. The -ticket flag everywhere is the
// operator's doc ticket, and -policy names a policy file listing the log
// origin, operator and witness keys, notary keys, and the thresholds.
package main

import (
	"context"
	"crypto/rand"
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

	"github.com/tmc/go-iroh-experiments/notaryiroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"golang.org/x/mod/sumdb/note"
)

// stdout is where subcommands print; tests replace it.
var stdout io.Writer = os.Stdout

const usageText = `usage:
	notary-iroh keygen   -key <file>
	notary-iroh operator -origin <name> -policy <file> -ticket-file <file> [-notary <pub>]... [-notary-k <n>]
	notary-iroh notary   -ticket <t> -policy <file> -key <file> [-denylist <file>]
	notary-iroh codesign -key <file> <file>
	notary-iroh notarize -ticket <t> -policy <file> -key <file> [-cache <dir>] <file>
	notary-iroh staple   [-cache <dir>] <file>
	notary-iroh assess   [-ticket <t>] -policy <file> [-head <file>] <file>
	notary-iroh revoke   -ticket <t> -policy <file> -key <file> [-reason <text>] <cdhash>
	notary-iroh log      -ticket <t> -policy <file>
`

func usage() {
	fmt.Fprint(os.Stderr, usageText)
	os.Exit(2)
}

func main() {
	log.SetFlags(0)
	log.SetPrefix("notary-iroh: ")
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run, ok := commands[os.Args[1]]
	if !ok {
		usage()
	}
	if err := run(ctx, os.Args[2:]); err != nil && !errors.Is(err, context.Canceled) {
		log.Fatal(err)
	}
}

var commands = map[string]func(context.Context, []string) error{
	"keygen":   runKeygen,
	"operator": runOperator,
	"notary":   runNotary,
	"codesign": runCodesign,
	"notarize": runNotarize,
	"staple":   runStaple,
	"assess":   runAssess,
	"revoke":   runRevoke,
	"log":      runLog,
}

// stringList collects repeated string flags.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

func (l *stringList) Set(s string) error { *l = append(*l, s); return nil }

// A node is one iroh endpoint with gossip registered plus any extra
// protocol handlers.
type node struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
}

func bindNode(ctx context.Context, bind string, extra map[string]iroh.ProtocolHandler) (*node, error) {
	addr, err := netip.ParseAddrPort(bind)
	if err != nil {
		return nil, fmt.Errorf("parse bind address %q: %w", bind, err)
	}
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(addr))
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

// loadKey reads the ed25519 secret key stored as hex in name, creating one
// if the file does not exist.
func loadKey(name string) (key.SecretKey, error) {
	if name == "" {
		return key.SecretKey{}, errors.New("-key is required")
	}
	data, err := os.ReadFile(name)
	switch {
	case err == nil:
		k, err := key.ParseSecretKey(strings.TrimSpace(string(data)))
		if err != nil {
			return key.SecretKey{}, fmt.Errorf("parse %s: %w", name, err)
		}
		return k, nil
	case !errors.Is(err, os.ErrNotExist):
		return key.SecretKey{}, err
	}
	k, err := key.GenerateSecretKey()
	if err != nil {
		return key.SecretKey{}, err
	}
	b := k.Bytes()
	if err := os.WriteFile(name, []byte(hex.EncodeToString(b[:])+"\n"), 0o600); err != nil {
		return key.SecretKey{}, err
	}
	fmt.Fprintf(stdout, "generated key in %s\n  public key: %s\n", name, k.Public())
	return k, nil
}

func readPolicy(name string) (notaryiroh.Policy, error) {
	if name == "" {
		return notaryiroh.Policy{}, errors.New("-policy is required")
	}
	data, err := os.ReadFile(name)
	if err != nil {
		return notaryiroh.Policy{}, err
	}
	return notaryiroh.ParsePolicy(data)
}

// identityOf reads the identity of the file at name.
func identityOf(name string) (notaryiroh.Identity, error) {
	f, err := os.Open(name)
	if err != nil {
		return notaryiroh.Identity{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return notaryiroh.Identity{}, err
	}
	return notaryiroh.ReadIdentity(f, info.Size())
}

// cacheDir returns the directory notarize stores tickets in and staple
// reads them from.
func cacheDir(flagValue string) (string, error) {
	dir := flagValue
	if dir == "" {
		base, err := os.UserCacheDir()
		if err != nil {
			return "", err
		}
		dir = filepath.Join(base, "notary-iroh")
	}
	return dir, os.MkdirAll(dir, 0o700)
}

func runKeygen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	name := fs.String("key", "", "key file to create or read (required)")
	fs.Parse(args)
	k, err := loadKey(*name)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "public key: %s\n", k.Public())
	return nil
}

func runOperator(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("operator", flag.ExitOnError)
	origin := fs.String("origin", "", "log origin (required)")
	policyFile := fs.String("policy", "", "policy file to write (required)")
	ticketFile := fs.String("ticket-file", "", "file to write the doc ticket to")
	var notaryKeys, witnessKeys stringList
	fs.Var(&notaryKeys, "notary", "notary public key (repeatable)")
	fs.Var(&witnessKeys, "witness", "witness note verifier key (repeatable)")
	notaryK := fs.Int("notary-k", 0, "allow verdicts a ticket needs (default: every notary)")
	witnessK := fs.Int("witness-k", 0, "witness cosignatures a checkpoint needs")
	maxAge := fs.Float64("max-age", 0, "hours an assessor's view of the log may be stale; 0 disables")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if *origin == "" || *policyFile == "" {
		return errors.New("operator: -origin and -policy are required")
	}
	signer, vkey, err := generateLogKey(*origin)
	if err != nil {
		return err
	}
	policy := notaryiroh.Policy{
		Origin:      *origin,
		OperatorKey: vkey,
		WitnessKeys: witnessKeys,
		WitnessK:    *witnessK,
		NotaryK:     *notaryK,
		MaxAge:      time.Duration(*maxAge * float64(time.Hour)),
	}
	for _, s := range notaryKeys {
		k, err := key.ParsePublicKey(s)
		if err != nil {
			return fmt.Errorf("parse notary key %q: %w", s, err)
		}
		policy.Notaries = append(policy.Notaries, k)
	}
	if policy.NotaryK == 0 {
		policy.NotaryK = len(policy.Notaries)
	}
	text, err := policy.MarshalText()
	if err != nil {
		return err
	}
	if err := os.WriteFile(*policyFile, text, 0o644); err != nil {
		return err
	}

	logOp, err := tlogiroh.NewOperator(*origin, signer)
	if err != nil {
		return err
	}
	// Publish an empty tree so the timeline names the operator's author id
	// before the first record; readers derive it from any entry.
	if _, err := logOp.Publish(ctx); err != nil {
		return err
	}
	n, err := bindNode(ctx, *bind, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: logOp.Blobs()},
		docs.ALPN: &docs.Handler{
			Store:     logOp.Doc(),
			BlobStore: logOp.Blobs(),
			Allow:     func(ns docs.NamespaceID, _ key.EndpointID) bool { return ns == logOp.Namespace() },
		},
	})
	if err != nil {
		return err
	}
	defer n.shutdown()
	ticket := logOp.Ticket([]netaddr.EndpointAddr{n.addr()}).String()
	if *ticketFile != "" {
		if err := os.WriteFile(*ticketFile, []byte(ticket+"\n"), 0o644); err != nil {
			return err
		}
	}
	checkpoints, err := n.gossip.Subscribe(ctx, tlogiroh.TopicID(*origin), nil)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer checkpoints.Close()
	submit, err := n.gossip.Subscribe(ctx, notaryiroh.SubmitTopicID(*origin), nil)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer submit.Close()
	revoke, err := n.gossip.Subscribe(ctx, notaryiroh.RevokeTopicID(*origin), nil)
	if err != nil {
		return fmt.Errorf("subscribe: %w", err)
	}
	defer revoke.Close()

	fmt.Fprintf(stdout, "serving log %q at %v\n  policy: %s\n  doc ticket: %s\n",
		*origin, n.ep.LocalAddr(), *policyFile, ticket)
	return (&notaryiroh.Operator{Log: logOp}).Run(ctx, submit, revoke, checkpoints)
}

// generateLogKey generates the operator's note key, prints both halves,
// and returns the signer with the encoded verifier key for the policy file.
// The log lives in memory, so the identity lasts as long as the process.
func generateLogKey(name string) (note.Signer, string, error) {
	skey, vkey, err := note.GenerateKey(rand.Reader, name)
	if err != nil {
		return nil, "", fmt.Errorf("generate key: %w", err)
	}
	signer, err := note.NewSigner(skey)
	if err != nil {
		return nil, "", err
	}
	fmt.Fprintf(stdout, "generated log key %s\n  verifier key: %s\n  signing key:  %s  (keep secret)\n", name, vkey, skey)
	return signer, vkey, nil
}

// A session is the read side shared by the subcommands that talk to a log:
// a bound endpoint, a doc replica of the operator's timeline, and a mirror
// over it.
type session struct {
	node   *node
	policy notaryiroh.Policy
	ticket docs.DocTicket
	opAddr netaddr.EndpointAddr
	doc    *docs.MemoryStore
	mirror *notaryiroh.Mirror
}

// open parses the doc ticket, binds an endpoint, and syncs the replica
// until the operator's author id is known.
func open(ctx context.Context, ticketStr string, policy notaryiroh.Policy, bind string, extra map[string]iroh.ProtocolHandler) (*session, error) {
	if ticketStr == "" {
		return nil, errors.New("-ticket is required")
	}
	ticket, err := docs.ParseTicket(strings.TrimSpace(ticketStr))
	if err != nil {
		return nil, fmt.Errorf("parse ticket: %w", err)
	}
	nodes := ticket.Nodes()
	if len(nodes) == 0 {
		return nil, errors.New("ticket lists no nodes")
	}
	n, err := bindNode(ctx, bind, extra)
	if err != nil {
		return nil, err
	}
	s := &session{node: n, policy: policy, ticket: ticket, opAddr: nodes[0], doc: docs.NewMemoryStore()}
	namespace := ticket.Capability().NamespaceID()
	author, err := s.waitAuthor(ctx, namespace)
	if err != nil {
		n.shutdown()
		return nil, err
	}
	logPolicy, err := policy.Log()
	if err != nil {
		n.shutdown()
		return nil, err
	}
	s.mirror = notaryiroh.NewMirror(tlogiroh.NewClient(logPolicy, tlogiroh.Source{
		Doc:       s.doc,
		Namespace: namespace,
		Author:    author,
		Get:       tlogiroh.DialBlobGetter(n.ep, s.opAddr),
	}))
	return s, nil
}

// waitAuthor syncs the replica until it holds a timeline entry and returns
// that entry's author: the timeline is single-writer, so any entry names
// the operator.
func (s *session) waitAuthor(ctx context.Context, namespace docs.NamespaceID) (docs.AuthorID, error) {
	for {
		if err := s.syncDoc(ctx, namespace); err == nil {
			for _, entry := range s.doc.Entries() {
				if entry.Entry.Namespace() == namespace {
					return entry.Entry.Author(), nil
				}
			}
		}
		select {
		case <-ctx.Done():
			return docs.AuthorID{}, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func (s *session) syncDoc(ctx context.Context, namespace docs.NamespaceID) error {
	_, err := docs.Sync(ctx, s.node.ep, s.opAddr, namespace, s.doc, nil, docs.DefaultSyncConfig())
	return err
}

// sync refreshes the doc replica and catches the mirror up to it.
func (s *session) sync(ctx context.Context) error {
	if err := s.syncDoc(ctx, s.ticket.Capability().NamespaceID()); err != nil {
		return err
	}
	return s.mirror.Sync(ctx)
}

// syncLoop keeps the replica and mirror fresh; errors are transient and
// resolved by the next tick.
func (s *session) syncLoop(ctx context.Context, every time.Duration) {
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = s.sync(ctx)
		}
	}
}

func (s *session) join(ctx context.Context, id gossip.TopicID) (*gossip.Topic, error) {
	topic, err := s.node.gossip.Subscribe(ctx, id, s.ticket.Nodes())
	if err != nil {
		return nil, fmt.Errorf("subscribe: %w", err)
	}
	return topic, nil
}

func runCodesign(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("codesign", flag.ExitOnError)
	keyFile := fs.String("key", "", "developer key file (required; created if missing)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("codesign: exactly one file is required")
	}
	name := fs.Arg(0)
	k, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	id, err := identityOf(name)
	if err != nil {
		return err
	}
	sig, err := notaryiroh.Sign(id, k)
	if err != nil {
		return err
	}
	data, err := sig.MarshalBinary()
	if err != nil {
		return err
	}
	if err := os.WriteFile(name+".sig", data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "%s\n  %s\n  developer: %s\n  signature: %s\n", name, id, k.Public(), name+".sig")
	if id.Format == notaryiroh.FormatSHA256 {
		fmt.Fprintf(stdout, "  note: not a signed Mach-O; the cdhash is the SHA-256 of the file\n")
	}
	return nil
}

func runNotarize(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notarize", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the operator (required)")
	policyFile := fs.String("policy", "", "policy file (required)")
	keyFile := fs.String("key", "", "developer key file (required)")
	cache := fs.String("cache", "", "directory to cache the ticket in")
	wait := fs.Duration("wait", 2*time.Minute, "how long to wait for the notary verdicts")
	serve := fs.Duration("serve", 0, "how long to keep offering the ticket to the swarm afterwards")
	resubmit := fs.Duration("resubmit", 5*time.Second, "how often to re-announce the submission while waiting")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("notarize: exactly one file is required")
	}
	name := fs.Arg(0)
	policy, err := readPolicy(*policyFile)
	if err != nil {
		return err
	}
	k, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	id, err := identityOf(name)
	if err != nil {
		return err
	}
	file, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	// Serve the submitted bytes so notaries can fetch and scan them.
	store, err := blobs.NewMemStore()
	if err != nil {
		return err
	}
	blobHash, err := store.Add(file)
	if err != nil {
		return err
	}
	s, err := open(ctx, *ticket, policy, *bind, map[string]iroh.ProtocolHandler{
		blobs.ALPN: blobStreamHandler{store: store},
	})
	if err != nil {
		return err
	}
	defer s.node.shutdown()
	submit, err := s.join(ctx, notaryiroh.SubmitTopicID(policy.Origin))
	if err != nil {
		return err
	}
	defer submit.Close()
	if err := submit.Joined(ctx); err != nil {
		return fmt.Errorf("join submission topic: %w", err)
	}
	go s.syncLoop(ctx, time.Second)

	offer := blobs.NewTicket(s.node.addr(), blobHash, blobs.Raw).String()
	// Each announcement carries a fresh timestamp, so re-announcing is a
	// new gossip message rather than a byte-identical one the swarm has
	// already deduplicated. Notaries that joined after the first
	// announcement therefore still hear the submission.
	announce := func(ctx context.Context) error {
		sub, err := notaryiroh.NewSubmission(id, blobHash.Bytes(), k)
		if err != nil {
			return err
		}
		return notaryiroh.Announce(ctx, submit, notaryiroh.Record{Submission: &sub}, offer)
	}
	if err := announce(ctx); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "submitted %s\n  %s\n  waiting for %d of %d notaries\n", name, id, policy.NotaryK, len(policy.Notaries))

	waitCtx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	var t *notaryiroh.Ticket
	for last := time.Now(); t == nil; {
		_ = s.sync(waitCtx)
		if issued, err := s.mirror.Ticket(id.CDHash, policy); err == nil {
			t = issued
			break
		}
		if *resubmit > 0 && time.Since(last) >= *resubmit {
			last = time.Now()
			if err := announce(waitCtx); err != nil && waitCtx.Err() == nil {
				return err
			}
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("notarize: no ticket for %x: %w", id.CDHash, waitCtx.Err())
		case <-time.After(500 * time.Millisecond):
		}
	}
	cancel()
	dir, err := cacheDir(*cache)
	if err != nil {
		return err
	}
	data, err := t.MarshalBinary()
	if err != nil {
		return err
	}
	path := filepath.Join(dir, fmt.Sprintf("%x.ticket", t.CDHash))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "ticket issued with %d entries\n  cached: %s\n", len(t.Entries), path)
	if *serve <= 0 {
		return nil
	}
	// Offer the ticket to assessors that have no stapled copy.
	tickets := notaryiroh.NewTicketService(store, s.node.addr())
	if _, err := tickets.Add(t); err != nil {
		return err
	}
	topic, err := s.join(ctx, notaryiroh.TicketTopicID(t.CDHash))
	if err != nil {
		return err
	}
	defer topic.Close()
	fmt.Fprintf(stdout, "offering the ticket for %v\n", *serve)
	serveCtx, stop := context.WithTimeout(ctx, *serve)
	defer stop()
	if err := tickets.Run(serveCtx, topic); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func runStaple(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("staple", flag.ExitOnError)
	cache := fs.String("cache", "", "directory notarize cached the ticket in")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("staple: exactly one file is required")
	}
	name := fs.Arg(0)
	id, err := identityOf(name)
	if err != nil {
		return err
	}
	dir, err := cacheDir(*cache)
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%x.ticket", id.CDHash)))
	if err != nil {
		return fmt.Errorf("staple: no cached ticket for %x: %w", id.CDHash, err)
	}
	var t notaryiroh.Ticket
	if err := t.UnmarshalBinary(data); err != nil {
		return err
	}
	if err := os.WriteFile(name+".ticket", data, 0o644); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "stapled %s\n", name+".ticket")
	return nil
}

func runAssess(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("assess", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket, to learn revocations and fetch an unstapled ticket")
	policyFile := fs.String("policy", "", "policy file (required)")
	head := fs.String("head", "", "file persisting the last accepted checkpoint")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fetch := fs.Duration("fetch", 10*time.Second, "how long to wait for a ticket from the swarm")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("assess: exactly one file is required")
	}
	name := fs.Arg(0)
	policy, err := readPolicy(*policyFile)
	if err != nil {
		return err
	}
	id, err := identityOf(name)
	if err != nil {
		return err
	}
	sigData, err := os.ReadFile(name + ".sig")
	if err != nil {
		return fmt.Errorf("assess: no developer signature: %w", err)
	}
	var sig notaryiroh.Signature
	if err := sig.UnmarshalBinary(sigData); err != nil {
		return err
	}
	assessor := &notaryiroh.Assessor{Policy: policy}
	if *head != "" {
		if data, err := os.ReadFile(*head); err == nil {
			assessor.Head = data
			if info, err := os.Stat(*head); err == nil {
				assessor.Observed = info.ModTime()
			}
		}
	}

	var t *notaryiroh.Ticket
	if data, err := os.ReadFile(name + ".ticket"); err == nil {
		t = new(notaryiroh.Ticket)
		if err := t.UnmarshalBinary(data); err != nil {
			return err
		}
	}
	// With a doc ticket the assessor also tails the log, both to learn
	// revocations and to fetch a ticket that was never stapled.
	if *ticket != "" {
		s, err := open(ctx, *ticket, policy, *bind, nil)
		if err != nil {
			return err
		}
		defer s.node.shutdown()
		if err := s.sync(ctx); err != nil && !errors.Is(err, tlogiroh.ErrNoCheckpoint) {
			return err
		}
		assessor.Revocations = s.mirror
		if note := s.mirror.Client().HeadNote(); note != nil {
			assessor.Head, assessor.Observed = note, time.Now()
			if *head != "" {
				if err := os.WriteFile(*head, note, 0o600); err != nil {
					return err
				}
			}
		}
		if t == nil {
			t, err = fetchTicket(ctx, s, id.CDHash, *fetch)
			if err != nil {
				return err
			}
		}
	}
	if t == nil {
		return fmt.Errorf("assess: no ticket beside %s and no -ticket to fetch one with", name)
	}
	assessment := assessor.Assess(id, sig, t)
	fmt.Fprint(stdout, assessment)
	if err := assessment.Err(); err != nil {
		return fmt.Errorf("rejected: %w", err)
	}
	fmt.Fprintf(stdout, "accepted: %s\n", name)
	return nil
}

// fetchTicket asks the swarm for the ticket for cdhash.
func fetchTicket(ctx context.Context, s *session, cdhash [32]byte, wait time.Duration) (*notaryiroh.Ticket, error) {
	topic, err := s.join(ctx, notaryiroh.TicketTopicID(cdhash))
	if err != nil {
		return nil, err
	}
	defer topic.Close()
	if err := topic.Joined(ctx); err != nil {
		return nil, fmt.Errorf("join ticket topic: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	return notaryiroh.FetchTicket(ctx, s.node.ep, topic, cdhash)
}

func runNotary(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("notary", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the operator (required)")
	policyFile := fs.String("policy", "", "policy file (required)")
	keyFile := fs.String("key", "", "notary key file (required; created if missing)")
	denylist := fs.String("denylist", "", "file of hex sha256 hashes to reject")
	maxSize := fs.Int64("max-size", 0, "largest blob to scan in bytes (0: the default)")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	policy, err := readPolicy(*policyFile)
	if err != nil {
		return err
	}
	k, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	if !policy.HasNotary(k.Public().Bytes()) {
		fmt.Fprintf(stdout, "warning: %s is not a notary in %s; its verdicts will be ignored\n", k.Public(), *policyFile)
	}
	deny := map[[32]byte]bool{}
	if *denylist != "" {
		if deny, err = notaryiroh.OpenDenylist(*denylist); err != nil {
			return err
		}
	}
	s, err := open(ctx, *ticket, policy, *bind, nil)
	if err != nil {
		return err
	}
	defer s.node.shutdown()
	submit, err := s.join(ctx, notaryiroh.SubmitTopicID(policy.Origin))
	if err != nil {
		return err
	}
	defer submit.Close()
	if err := submit.Joined(ctx); err != nil {
		return fmt.Errorf("join submission topic: %w", err)
	}
	fmt.Fprintf(stdout, "notary %s reviewing submissions for %q (%d denied hashes)\n", k.Public(), policy.Origin, len(deny))
	n := &notaryiroh.Notary{
		Key:     k,
		Scanner: notaryiroh.BlobScanner{MaxSize: *maxSize, Deny: deny},
		Fetch:   notaryiroh.EndpointFetcher(s.node.ep),
	}
	return n.Run(ctx, submit)
}

func runRevoke(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("revoke", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the operator (required)")
	policyFile := fs.String("policy", "", "policy file (required)")
	keyFile := fs.String("key", "", "notary key file (required)")
	reason := fs.String("reason", "revoked", "why the cdhash is revoked")
	settle := fs.Duration("settle", 2*time.Second, "how long to stay online after flooding")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("revoke: exactly one cdhash is required")
	}
	var cdhash [32]byte
	if _, err := hex.Decode(cdhash[:], []byte(fs.Arg(0))); err != nil || len(fs.Arg(0)) != 64 {
		return fmt.Errorf("revoke: %q is not a hex cdhash", fs.Arg(0))
	}
	policy, err := readPolicy(*policyFile)
	if err != nil {
		return err
	}
	k, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	s, err := open(ctx, *ticket, policy, *bind, nil)
	if err != nil {
		return err
	}
	defer s.node.shutdown()
	revoke, err := s.join(ctx, notaryiroh.RevokeTopicID(policy.Origin))
	if err != nil {
		return err
	}
	defer revoke.Close()
	if err := revoke.Joined(ctx); err != nil {
		return fmt.Errorf("join revocation topic: %w", err)
	}
	n := &notaryiroh.Notary{Key: k}
	if _, err := n.Revoke(ctx, revoke, cdhash, *reason); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "revoked %x: %s\n", cdhash, *reason)
	// Stay online long enough for the flood and the log append to happen.
	select {
	case <-ctx.Done():
	case <-time.After(*settle):
	}
	return nil
}

func runLog(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("log", flag.ExitOnError)
	ticket := fs.String("ticket", "", "doc ticket printed by the operator (required)")
	policyFile := fs.String("policy", "", "policy file (required)")
	bind := fs.String("bind", "[::1]:0", "UDP address to bind")
	fs.Parse(args)
	policy, err := readPolicy(*policyFile)
	if err != nil {
		return err
	}
	s, err := open(ctx, *ticket, policy, *bind, nil)
	if err != nil {
		return err
	}
	defer s.node.shutdown()
	checkpoints, err := s.join(ctx, tlogiroh.TopicID(policy.Origin))
	if err != nil {
		return err
	}
	defer checkpoints.Close()
	go s.syncLoop(ctx, time.Second)
	fmt.Fprintf(stdout, "tailing %q\n", policy.Origin)
	next := int64(0)
	for cp, err := range s.mirror.Watch(ctx, checkpoints) {
		if err != nil {
			continue
		}
		for i, rec := range s.mirror.Entries(next) {
			fmt.Fprintf(stdout, "%d\t%s\n", i, describe(rec))
			next = i + 1
		}
		fmt.Fprintf(stdout, "checkpoint: size %d\n", cp.Tree.N)
	}
	return ctx.Err()
}

// describe renders one log record as a line.
func describe(rec notaryiroh.Record) string {
	switch {
	case rec.Submission != nil:
		return fmt.Sprintf("submission %s by %x", rec.Submission.Identity, rec.Submission.Developer[:8])
	case rec.Verdict != nil:
		v := rec.Verdict
		return fmt.Sprintf("verdict %x by %x allow=%v %s", v.CDHash[:8], v.Notary[:8], v.Allow, v.Reason)
	case rec.Revocation != nil:
		r := rec.Revocation
		return fmt.Sprintf("revocation %x by %x %s", r.CDHash[:8], r.Notary[:8], r.Reason)
	}
	return "empty record"
}
