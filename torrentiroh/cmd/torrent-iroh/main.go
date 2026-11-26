// Torrent-iroh publishes, downloads, and seeds file trees over iroh.
//
// Usage:
//
//	torrent-iroh add     [-name text] [-piece-size size] [-tracker addr ...] path ...
//	torrent-iroh get     [-out dir] [-tracker addr ...] [-seed-for duration] magnet
//	torrent-iroh seed    [-tracker addr ...] [-until time] [-max-bytes n] magnet
//	torrent-iroh status  [magnet]
//	torrent-iroh inspect magnet
//	torrent-iroh collect [-max-bytes n]
//
// A magnet is an iroh-torrent URI or a bare base32 manifest hash; local
// configuration may supply the trackers, so the bare hash is enough here.
//
// Add imports a tree, writes its manifest, and prints the magnet. Get
// downloads to a destination that must not already exist and publishes it
// only after every file verifies. Seed serves already verified content until
// interrupted. Collect releases retention that has expired.
//
// Status and inspect are the two read commands. Status is local-only: it
// dials no tracker and no peer, so it reports what this machine holds and
// never what the network says. Inspect may fetch the manifest, but never file
// pieces, and never writes to the destination filesystem.
//
// Flags common to every command:
//
//	-dir    blob store and key directory (default $HOME/.torrent-iroh)
//	-quiet  suppress progress on standard error
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/torrentiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("torrent-iroh: ")
	if len(os.Args) < 2 {
		usage()
	}
	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "add":
		err = runAdd(args)
	case "get":
		err = runGet(args)
	case "seed":
		err = runSeed(args)
	case "status":
		err = runStatus(args)
	case "inspect":
		err = runInspect(args)
	case "collect":
		err = runCollect(args)
	case "help", "-h", "--help":
		usage()
	default:
		log.Fatalf("unknown command %q", cmd)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: torrent-iroh <command> [flags] [arguments]

commands:
  add      publish a file tree and print its magnet
  get      download a torrent and materialize it
  seed     serve already verified content
  status   report what this store holds, without any network access
  inspect  print a manifest without fetching any file piece
  collect  release retention that has expired

run "torrent-iroh <command> -h" for the flags of one command
`)
	os.Exit(2)
}

// options are the flags every command shares.
type options struct {
	dir      string
	quiet    bool
	noLookup bool
	peers    trackerList
}

func (o *options) register(fs *flag.FlagSet) {
	fs.StringVar(&o.dir, "dir", defaultDir(), "blob store and key directory")
	fs.BoolVar(&o.quiet, "quiet", false, "suppress progress on standard error")
	fs.BoolVar(&o.noLookup, "no-lookup", false, "do not publish to or resolve from the public address-lookup service")
	fs.Var(&o.peers, "peer", "peer to use directly, as id@addr, bypassing discovery (repeatable)")
}

func defaultDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return ".torrent-iroh"
	}
	return filepath.Join(home, ".torrent-iroh")
}

// trackerList collects repeated -tracker flags.
type trackerList []netaddr.EndpointAddr

func (l *trackerList) String() string { return fmt.Sprintf("%d trackers", len(*l)) }

// Set accepts a tracker in either of the two forms a user has at hand: the
// "id@addr[,addr]" pair that content-tracker prints, or the opaque hint a
// magnet carries.
func (l *trackerList) Set(s string) error {
	addr, err := parseTracker(s)
	if err != nil {
		return err
	}
	*l = append(*l, addr)
	return nil
}

func parseTracker(s string) (netaddr.EndpointAddr, error) {
	idText, addrText, ok := strings.Cut(s, "@")
	if !ok {
		// The magnet hint encoding, so an address can be copied straight
		// out of a magnet.
		magnet, err := torrentiroh.ParseMagnet(torrentiroh.MagnetScheme + ":" + strings.Repeat("a", 52) + "?tr=" + s)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("tracker %q: %w", s, err)
		}
		return magnet.Trackers[0], nil
	}
	id, err := key.ParseEndpointID(idText)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("tracker %q: %w", s, err)
	}
	addr := netaddr.NewEndpointAddr(id)
	for part := range strings.SplitSeq(addrText, ",") {
		if part == "" {
			continue
		}
		if ap, err := netip.ParseAddrPort(part); err == nil {
			addr = addr.WithIP(ap)
			continue
		}
		ta, err := netaddr.ParseTransportAddr(part)
		if err != nil {
			return netaddr.EndpointAddr{}, fmt.Errorf("tracker %q: %w", s, err)
		}
		addr = addr.WithAddrs(ta)
	}
	if addr.IsEmpty() {
		return netaddr.EndpointAddr{}, fmt.Errorf("tracker %q: no address", s)
	}
	return addr, nil
}

// store opens the blob store under the working directory.
func openStore(dir string) (*blobs.FSStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return blobs.NewFSStore(filepath.Join(dir, "blobs"))
}

// loadKey returns the endpoint identity, creating it on first use so a peer
// keeps the same key across restarts.
func loadKey(dir string) (key.SecretKey, error) {
	path := filepath.Join(dir, "key")
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
		return key.ParseSecretKey(strings.TrimSpace(string(b)))
	case !errors.Is(err, os.ErrNotExist):
		return key.SecretKey{}, err
	}
	sk, err := key.GenerateSecretKey()
	if err != nil {
		return key.SecretKey{}, err
	}
	seed := sk.Bytes()
	if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
		return key.SecretKey{}, err
	}
	return sk, nil
}

// node is a bound endpoint with a client, ready to serve and to fetch.
type node struct {
	ep     *iroh.Endpoint
	client *torrentiroh.Client
	store  *blobs.FSStore
}

// dial brings up an endpoint that serves blobs and availability and downloads
// through the given trackers.
func dial(ctx context.Context, opts options, trackers []netaddr.EndpointAddr) (*node, error) {
	store, err := openStore(opts.dir)
	if err != nil {
		return nil, err
	}
	sk, err := loadKey(opts.dir)
	if err != nil {
		return nil, err
	}
	bind := []iroh.Option{iroh.WithSecretKey(sk)}
	if !opts.noLookup {
		// A tracker answers with endpoint keys, so reaching a peer needs an
		// address-lookup service. This is the public one; -no-lookup turns
		// it off for a swarm that uses -peer addresses instead.
		services := new(iroh.AddressLookupServices)
		if pub, err := iroh.N0PkarrPublisher(sk, nil); err == nil {
			services.AddPublisher(pub)
		}
		if res, err := iroh.N0PkarrResolver(nil); err == nil {
			services.AddResolver(res)
		}
		if !services.IsEmpty() {
			bind = append(bind, iroh.WithAddressLookup(services))
		}
	}
	ep, err := iroh.Bind(ctx, bind...)
	if err != nil {
		return nil, err
	}
	// Configured trackers and directly named peers are unioned: neither can
	// suppress the other.
	// Directly named peers come first because they carry addresses; a
	// tracker answers with keys alone.
	var discovery torrentiroh.MultiDiscovery
	if len(opts.peers) > 0 {
		discovery = append(discovery, &torrentiroh.StaticDiscovery{Peers: opts.peers})
	}
	discovery = append(discovery, torrentiroh.NewTrackerDiscovery(ep, trackers))
	client, err := torrentiroh.NewClient(store, discovery, torrentiroh.EndpointDialer(ep), torrentiroh.Policy{})
	if err != nil {
		return nil, err
	}
	if _, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{
		blobs.ALPN:       blobHandler{store: store},
		torrentiroh.ALPN: torrentiroh.Handler{Source: client},
	}, nil); err != nil {
		return nil, err
	}
	return &node{ep: ep, client: client, store: store}, nil
}

// blobHandler serves every stream of a blobs-ALPN connection from the store.
type blobHandler struct{ store blobs.Store }

func (h blobHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	return blobs.ServeBlobStreams(ctx, func(ctx context.Context) (blobs.BidiStream, error) {
		return conn.AcceptStream(ctx)
	}, h.store)
}

func runAdd(args []string) error {
	fs := flag.NewFlagSet("add", flag.ExitOnError)
	var opts options
	opts.register(fs)
	name := fs.String("name", "", "display name recorded in the magnet; untrusted presentation text")
	pieceSize := fs.String("piece-size", "4MiB", "piece size, a power of two between 256KiB and 16MiB")
	var trackers trackerList
	fs.Var(&trackers, "tracker", "tracker to announce to and record in the magnet (repeatable)")
	fs.Parse(args)
	if fs.NArg() == 0 {
		return errors.New("add: no paths")
	}
	size, err := parseSize(*pieceSize)
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()

	// Adding is local work; an endpoint is needed only to announce.
	if len(trackers) == 0 {
		store, err := openStore(opts.dir)
		if err != nil {
			return err
		}
		client, err := torrentiroh.NewClient(store, nil, nil, torrentiroh.Policy{})
		if err != nil {
			return err
		}
		magnet, err := client.Add(ctx, fs.Args(), torrentiroh.AddOptions{Name: *name, PieceSize: size})
		if err != nil {
			return err
		}
		fmt.Println(magnet)
		return nil
	}
	n, err := dial(ctx, opts, trackers)
	if err != nil {
		return err
	}
	defer n.ep.Shutdown(context.Background())
	magnet, err := n.client.Add(ctx, fs.Args(), torrentiroh.AddOptions{
		Name:      *name,
		PieceSize: size,
		Trackers:  trackers,
		Announce:  true,
	})
	if err != nil {
		return err
	}
	fmt.Println(magnet)
	return nil
}

func runGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	var opts options
	opts.register(fs)
	out := fs.String("out", "", "destination path; must not exist (default: the display name or the manifest hash)")
	seedFor := fs.Duration("seed-for", 0, "keep serving the completed torrent for this long")
	var trackers trackerList
	fs.Var(&trackers, "tracker", "tracker to query in addition to the magnet's (repeatable)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("get: want one magnet")
	}
	magnet, err := torrentiroh.ParseMagnet(fs.Arg(0))
	if err != nil {
		return err
	}
	dst := *out
	if dst == "" {
		// A display name is untrusted text from the magnet, so it names a
		// destination only when it is a single safe path element.
		if safeName(magnet.DisplayName) {
			dst = magnet.DisplayName
		} else {
			dst = magnet.Manifest.String()
		}
	}
	ctx, stop := signalContext()
	defer stop()
	n, err := dial(ctx, opts, trackers)
	if err != nil {
		return err
	}
	defer n.ep.Shutdown(context.Background())
	if !opts.quiet {
		log.Printf("fetching %v to %s", magnet.Manifest.Short(), dst)
	}
	if err := n.client.Get(ctx, magnet, dst, torrentiroh.GetOptions{
		SeedFor:  *seedFor,
		Trackers: trackers,
	}); err != nil {
		return err
	}
	if !opts.quiet {
		log.Printf("verified %s", dst)
	}
	if *seedFor > 0 {
		if !opts.quiet {
			log.Printf("seeding for %v", *seedFor)
		}
		return n.client.Seed(ctx, magnet.Manifest, torrentiroh.SeedOptions{Until: time.Now().Add(*seedFor)})
	}
	return nil
}

func runSeed(args []string) error {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	var opts options
	opts.register(fs)
	until := fs.String("until", "", "stop seeding at this RFC 3339 time")
	maxBytes := fs.String("max-bytes", "", "release seeds over this many bytes, least recently served first")
	var trackers trackerList
	fs.Var(&trackers, "tracker", "tracker to announce to (repeatable)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("seed: want one magnet")
	}
	magnet, err := torrentiroh.ParseMagnet(fs.Arg(0))
	if err != nil {
		return err
	}
	var seedOpts torrentiroh.SeedOptions
	if *until != "" {
		t, err := time.Parse(time.RFC3339, *until)
		if err != nil {
			return fmt.Errorf("seed: -until: %w", err)
		}
		seedOpts.Until = t
	}
	if *maxBytes != "" {
		n, err := parseBytes(*maxBytes)
		if err != nil {
			return fmt.Errorf("seed: -max-bytes: %w", err)
		}
		seedOpts.QuotaBytes = n
	}
	ctx, stop := signalContext()
	defer stop()
	n, err := dial(ctx, opts, append(trackers, magnet.Trackers...))
	if err != nil {
		return err
	}
	defer n.ep.Shutdown(context.Background())
	st, err := n.client.Status(magnet.Manifest)
	if err != nil {
		return err
	}
	if !st.Known {
		return fmt.Errorf("seed: %v is not in this store", magnet.Manifest.Short())
	}
	if !opts.quiet {
		log.Printf("peer %s", peerAddress(n.ep))
		log.Printf("seeding %v: %d of %d pieces", magnet.Manifest.Short(), st.Have, st.PieceCount)
	}
	return n.client.Seed(ctx, magnet.Manifest, seedOpts)
}

// runStatus reports local state. It binds no endpoint and contacts nothing.
func runStatus(args []string) error {
	fs := flag.NewFlagSet("status", flag.ExitOnError)
	var opts options
	opts.register(fs)
	fs.Parse(args)
	store, err := openStore(opts.dir)
	if err != nil {
		return err
	}
	client, err := torrentiroh.NewClient(store, nil, nil, torrentiroh.Policy{})
	if err != nil {
		return err
	}
	var ids []blobs.Hash
	if fs.NArg() == 1 {
		magnet, err := torrentiroh.ParseMagnet(fs.Arg(0))
		if err != nil {
			return err
		}
		ids = append(ids, magnet.Manifest)
	} else {
		ids = client.Torrents()
	}
	for _, id := range ids {
		st, err := client.Status(id)
		if err != nil {
			return err
		}
		if !st.Known {
			fmt.Printf("%v unknown\n", id.Short())
			continue
		}
		state := "partial"
		if st.Complete {
			state = "complete"
		}
		fmt.Printf("%v %s %d/%d pieces %d/%d bytes", id.Short(), state, st.Have, st.PieceCount, st.HaveBytes, st.TotalSize)
		for _, pin := range st.Pins {
			if pin.Kind == torrentiroh.PinUntil {
				fmt.Printf(" pin:%s(%s)", pin.Kind, pin.Deadline.Format(time.RFC3339))
				continue
			}
			fmt.Printf(" pin:%s", pin.Kind)
		}
		fmt.Println()
	}
	return nil
}

// runInspect prints a manifest. It may fetch the manifest blob, but never a
// file piece, and writes nothing to the destination filesystem.
func runInspect(args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	var opts options
	opts.register(fs)
	var trackers trackerList
	fs.Var(&trackers, "tracker", "tracker to query (repeatable)")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("inspect: want one magnet")
	}
	magnet, err := torrentiroh.ParseMagnet(fs.Arg(0))
	if err != nil {
		return err
	}
	ctx, stop := signalContext()
	defer stop()
	n, err := dial(ctx, opts, append(trackers, magnet.Trackers...))
	if err != nil {
		return err
	}
	defer n.ep.Shutdown(context.Background())
	m, err := n.client.Inspect(ctx, magnet)
	if err != nil {
		return err
	}
	fmt.Printf("manifest %v\n", magnet.Manifest)
	fmt.Printf("piece size %d\n", m.PieceSize)
	fmt.Printf("collection %v\n", m.CollectionRoot)
	fmt.Printf("total %d bytes in %d files, %d pieces\n", m.TotalSize, len(m.Files), m.PieceCount())
	if magnet.DisplayName != "" {
		// The display name is presentation text from an untrusted URI. It
		// is quoted so it cannot forge the shape of the listing below.
		fmt.Printf("display name %q (untrusted)\n", magnet.DisplayName)
	}
	for _, f := range m.Files {
		fmt.Printf("%o %12d %v %q\n", f.Mode, f.Size, f.Hash.Short(), f.Path)
	}
	return nil
}

func runCollect(args []string) error {
	fs := flag.NewFlagSet("collect", flag.ExitOnError)
	var opts options
	opts.register(fs)
	maxBytes := fs.String("max-bytes", "", "release seeds over this many bytes, least recently served first")
	fs.Parse(args)
	store, err := openStore(opts.dir)
	if err != nil {
		return err
	}
	client, err := torrentiroh.NewClient(store, nil, nil, torrentiroh.Policy{})
	if err != nil {
		return err
	}
	var collectOpts torrentiroh.CollectOptions
	if *maxBytes != "" {
		n, err := parseBytes(*maxBytes)
		if err != nil {
			return fmt.Errorf("collect: -max-bytes: %w", err)
		}
		collectOpts.SeedQuotaBytes = n
	}
	got, err := client.Collect(context.Background(), collectOpts)
	if err != nil {
		return err
	}
	fmt.Printf("expired %d pins, released %d torrents, deleted %d blobs\n", got.ExpiredPins, len(got.Released), got.DeletedRaw)
	return nil
}

// peerAddress renders this endpoint in the "id@addr" form the -peer and
// -tracker flags accept.
func peerAddress(ep *iroh.Endpoint) string {
	var addrs []string
	for _, ap := range ep.Addr().IPAddrs() {
		if !ap.Addr().IsUnspecified() {
			addrs = append(addrs, ap.String())
		}
	}
	// A socket bound to every interface reports the unspecified address,
	// which nothing can dial. Report the loopback form, which is what a peer
	// on this machine needs; a peer elsewhere reaches this endpoint through
	// the address-lookup service or a relay, not through this line.
	if local := ep.LocalAddr(); len(addrs) == 0 && local.IsValid() {
		if local.Addr().IsUnspecified() {
			loopback := netip.AddrPortFrom(netip.IPv6Loopback(), local.Port())
			addrs = append(addrs, loopback.String())
		} else {
			addrs = append(addrs, local.String())
		}
	}
	for _, u := range ep.Addr().RelayURLs() {
		addrs = append(addrs, "relay:"+u.String())
	}
	return fmt.Sprintf("%s@%s", ep.ID(), strings.Join(addrs, ","))
}

// signalContext returns a context cancelled by an interrupt, so a seed or a
// download stops cleanly and leaves no half-written destination.
func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// safeName reports whether an untrusted display name may be used as a
// destination path element.
func safeName(name string) bool {
	if name == "" || name == "." || name == ".." {
		return false
	}
	if strings.ContainsAny(name, "/\\\x00") {
		return false
	}
	return !strings.HasPrefix(name, "-")
}

// parseSize parses a piece size such as "4MiB" or a plain byte count.
func parseSize(s string) (uint32, error) {
	n, err := parseBytes(s)
	if err != nil {
		return 0, fmt.Errorf("piece size %q: %w", s, err)
	}
	if n > uint64(torrentiroh.MaxPieceSize) {
		return 0, fmt.Errorf("piece size %q exceeds %d", s, torrentiroh.MaxPieceSize)
	}
	return uint32(n), nil
}

// parseBytes parses a byte count with an optional binary unit suffix.
func parseBytes(s string) (uint64, error) {
	units := []struct {
		suffix string
		scale  uint64
	}{
		{"GiB", 1 << 30}, {"MiB", 1 << 20}, {"KiB", 1 << 10},
		{"G", 1 << 30}, {"M", 1 << 20}, {"K", 1 << 10}, {"B", 1},
	}
	text := strings.TrimSpace(s)
	scale := uint64(1)
	for _, u := range units {
		if rest, ok := strings.CutSuffix(text, u.suffix); ok {
			text, scale = rest, u.scale
			break
		}
	}
	n, err := strconv.ParseUint(strings.TrimSpace(text), 10, 64)
	if err != nil {
		return 0, err
	}
	if n > (1<<64-1)/scale {
		return 0, errors.New("value overflows")
	}
	return n * scale, nil
}
