package torrentiroh

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/contentdiscovery"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// TestNetwork runs a real swarm as four separate operating-system processes: a
// tracker, two seeders that each hold half the pieces and no complete file,
// and a downloader that starts from the magnet alone.
//
// It establishes protocol composition across process boundaries: that a
// torrent completes from providers none of which can serve it alone, that the
// result verifies, and that the finished downloader announces itself complete.
// It says nothing about internet-scale tracker load, NAT behavior, anonymity,
// or throughput; those need at least three physical hosts and per-piece
// provider and timing records.
//
// Peer addresses reach the downloader through a file the seeders write. That
// file stands in for an iroh address-lookup service: a tracker answers with
// endpoint keys, and something has to turn a key into a socket. The downloader
// is still told nothing about the content, the manifest, or which seeder holds
// which pieces.
func TestNetwork(t *testing.T) {
	if testing.Short() {
		t.Skip("network test")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 180*time.Second)
	defer cancel()

	// Build the torrent in the parent and hand the seeders its manifest.
	content := testContent(MinPieceSize*6 + 29)
	source := filepath.Join(writeTree(t, map[string][]byte{"data.bin": content}), "data.bin")
	builder := newTestClient(t)
	magnet, err := builder.Add(ctx, []string{source}, AddOptions{PieceSize: MinPieceSize})
	if err != nil {
		t.Fatalf("Add: %v", err)
	}
	m, _ := builder.Manifest(magnet.Manifest)
	manifestBytes, err := m.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	manifestFile := filepath.Join(t.TempDir(), "manifest.bin")
	if err := os.WriteFile(manifestFile, manifestBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	tracker := startHelper(t, ctx, "tracker", nil)
	trackerAddr := tracker.addr

	seederA := startHelper(t, ctx, "seeder", map[string]string{
		"TORRENTIROH_TRACKER":  encodeAddrText(trackerAddr),
		"TORRENTIROH_SOURCE":   source,
		"TORRENTIROH_MANIFEST": manifestFile,
		"TORRENTIROH_PARITY":   "0",
	})
	seederB := startHelper(t, ctx, "seeder", map[string]string{
		"TORRENTIROH_TRACKER":  encodeAddrText(trackerAddr),
		"TORRENTIROH_SOURCE":   source,
		"TORRENTIROH_MANIFEST": manifestFile,
		"TORRENTIROH_PARITY":   "1",
	})

	book := filepath.Join(t.TempDir(), "book")
	if err := os.WriteFile(book, []byte(encodeAddrText(seederA.addr)+"\n"+encodeAddrText(seederB.addr)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// The magnet carries the tracker as its only hint; the downloader learns
	// everything else from the tracker and the peers.
	magnet.Trackers = []netaddr.EndpointAddr{trackerAddr}
	out := filepath.Join(t.TempDir(), "out")
	downloader := startHelper(t, ctx, "downloader", map[string]string{
		"TORRENTIROH_MAGNET": magnet.String(),
		"TORRENTIROH_BOOK":   book,
		"TORRENTIROH_OUT":    out,
	})
	if err := downloader.cmd.Wait(); err != nil {
		t.Fatalf("downloader: %v\n%s", err, downloader.tail())
	}

	got, err := os.ReadFile(filepath.Join(out, "data.bin"))
	if err != nil {
		t.Fatalf("read result: %v", err)
	}
	if string(got) != string(content) {
		t.Fatal("the assembled file does not match the published content")
	}

	// The finished downloader announced itself complete, so the next peer to
	// arrive can fetch the whole torrent from it.
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		t.Fatal(err)
	}
	defer ep.Shutdown(context.Background())
	hosts, err := contentdiscovery.NewClient(ep).Query(ctx, trackerAddr, blobs.RawHash(magnet.Manifest), contentdiscovery.QueryFlags{Complete: true})
	if err != nil {
		t.Fatalf("query tracker: %v", err)
	}
	var complete []key.EndpointID
	for _, h := range hosts {
		if contentdiscovery.VerifySignedAnnounce(h) {
			complete = append(complete, h.Announce.Host)
		}
	}
	found := false
	for _, id := range complete {
		if id == downloader.addr.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("the downloader did not announce complete; tracker names %d complete hosts", len(complete))
	}
	// Neither seeder ever claimed to be complete: each holds half the pieces.
	for _, seeder := range []*helper{seederA, seederB} {
		for _, id := range complete {
			if id == seeder.addr.ID {
				t.Errorf("a half-holding seeder announced complete")
			}
		}
	}
}

// helper is one running child process.
type helper struct {
	cmd    *exec.Cmd
	addr   netaddr.EndpointAddr
	stdout *bufio.Reader
	stdin  io.WriteCloser
	log    *strings.Builder
}

func (h *helper) tail() string { return h.log.String() }

// startHelper re-executes the test binary in a helper role and waits for it to
// print its endpoint address.
func startHelper(t *testing.T, ctx context.Context, role string, env map[string]string) *helper {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperProcess$", "-test.timeout=170s")
	cmd.Env = append(os.Environ(),
		"TORRENTIROH_HELPER="+role,
		"TORRENTIROH_DIR="+t.TempDir(),
	)
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	cmd.Stderr = &log
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", role, err)
	}
	h := &helper{cmd: cmd, stdout: bufio.NewReader(stdout), stdin: stdin, log: &log}
	t.Cleanup(func() {
		stdin.Close()
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	line, err := h.stdout.ReadString('\n')
	if err != nil {
		t.Fatalf("%s did not report an address: %v\n%s", role, err, log.String())
	}
	text, ok := strings.CutPrefix(strings.TrimSpace(line), "ADDR ")
	if !ok {
		t.Fatalf("%s printed %q, want an ADDR line\n%s", role, line, log.String())
	}
	addr, err := decodeAddrText(text)
	if err != nil {
		t.Fatalf("%s address: %v", role, err)
	}
	h.addr = addr
	return h
}

// encodeAddrText and decodeAddrText move an endpoint address between processes
// using the same encoding a magnet uses for a tracker hint.
func encodeAddrText(addr netaddr.EndpointAddr) string {
	return base64.RawURLEncoding.EncodeToString(encodeEndpointAddr(addr))
}

func decodeAddrText(text string) (netaddr.EndpointAddr, error) {
	raw, err := base64.RawURLEncoding.DecodeString(text)
	if err != nil {
		return netaddr.EndpointAddr{}, err
	}
	return decodeEndpointAddr(raw)
}

// TestHelperProcess is the entry point for the child processes TestNetwork
// starts. It does nothing when run as an ordinary test.
func TestHelperProcess(t *testing.T) {
	role := os.Getenv("TORRENTIROH_HELPER")
	if role == "" {
		t.Skip("not a helper process")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// The parent closes our stdin to say we are done.
	go func() {
		io.Copy(io.Discard, os.Stdin)
		cancel()
	}()

	var err error
	switch role {
	case "tracker":
		err = runTrackerHelper(ctx)
	case "seeder":
		err = runSeederHelper(ctx)
	case "downloader":
		err = runDownloaderHelper(ctx)
	default:
		err = fmt.Errorf("unknown helper role %q", role)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}

// bindHelper binds a loopback endpoint and announces its address to the
// parent on stdout.
func bindHelper(ctx context.Context, handlers func(*iroh.Endpoint) map[string]iroh.ProtocolHandler) (*iroh.Endpoint, error) {
	ep, err := iroh.Bind(ctx, iroh.WithBindAddr(netip.AddrPortFrom(netip.IPv6Loopback(), 0)))
	if err != nil {
		return nil, err
	}
	if handlers != nil {
		if _, err := iroh.NewRouter(ep, handlers(ep), nil); err != nil {
			return nil, err
		}
	}
	addr := netaddr.NewEndpointAddr(ep.ID()).WithIP(ep.LocalAddr())
	fmt.Printf("ADDR %s\n", encodeAddrText(addr))
	return ep, nil
}

func runTrackerHelper(ctx context.Context) error {
	_, err := bindHelper(ctx, func(*iroh.Endpoint) map[string]iroh.ProtocolHandler {
		return map[string]iroh.ProtocolHandler{
			contentdiscovery.ALPN: contentdiscovery.NewTrackerHandler(contentdiscovery.NewStore(time.Hour)),
		}
	})
	if err != nil {
		return err
	}
	<-ctx.Done()
	return nil
}

// runSeederHelper stores only the pieces of its parity and serves them. It
// never imports a complete file, so it cannot satisfy a download by itself.
func runSeederHelper(ctx context.Context) error {
	manifestBytes, err := os.ReadFile(os.Getenv("TORRENTIROH_MANIFEST"))
	if err != nil {
		return err
	}
	m, err := ParseManifest(manifestBytes)
	if err != nil {
		return err
	}
	id, err := m.ID()
	if err != nil {
		return err
	}
	parity, err := strconv.Atoi(os.Getenv("TORRENTIROH_PARITY"))
	if err != nil {
		return err
	}
	body, err := os.ReadFile(os.Getenv("TORRENTIROH_SOURCE"))
	if err != nil {
		return err
	}
	store, err := blobs.NewFSStore(os.Getenv("TORRENTIROH_DIR"))
	if err != nil {
		return err
	}
	c, err := NewClient(store, nil, nil, Policy{})
	if err != nil {
		return err
	}
	if _, err := c.writeBlob(ctx, manifestBytes); err != nil {
		return err
	}
	if err := store.SetTag(tagName(id, tagManifest, ""), blobs.RawHash(id)); err != nil {
		return err
	}
	for i, ref := range m.Pieces() {
		if i%2 != parity {
			continue
		}
		if _, err := c.writeBlob(ctx, body[ref.Offset:ref.Offset+ref.Length]); err != nil {
			return err
		}
		if err := c.tagPiece(id, i, ref.Hash); err != nil {
			return err
		}
	}
	if err := c.Pin(id, PinSeed, time.Time{}); err != nil {
		return err
	}
	if _, err := c.register(ctx, m); err != nil {
		return err
	}
	st, err := c.Status(id)
	if err != nil {
		return err
	}
	if st.Complete {
		return fmt.Errorf("seeder %d holds every piece; the test would prove nothing", parity)
	}

	ep, err := bindHelper(ctx, func(ep *iroh.Endpoint) map[string]iroh.ProtocolHandler {
		return map[string]iroh.ProtocolHandler{
			blobs.ALPN: blobStreamHandler{store: store},
			ALPN:       Handler{Source: c},
		}
	})
	if err != nil {
		return err
	}
	tracker, err := decodeAddrText(os.Getenv("TORRENTIROH_TRACKER"))
	if err != nil {
		return err
	}
	c.discovery = NewTrackerDiscovery(ep, []netaddr.EndpointAddr{tracker})
	return c.Seed(ctx, id, SeedOptions{})
}

// runDownloaderHelper starts from the magnet alone.
func runDownloaderHelper(ctx context.Context) error {
	magnet, err := ParseMagnet(os.Getenv("TORRENTIROH_MAGNET"))
	if err != nil {
		return err
	}
	book, err := readAddressBook(os.Getenv("TORRENTIROH_BOOK"))
	if err != nil {
		return err
	}
	store, err := blobs.NewFSStore(os.Getenv("TORRENTIROH_DIR"))
	if err != nil {
		return err
	}
	ep, err := bindHelper(ctx, nil)
	if err != nil {
		return err
	}
	disc := NewTrackerDiscovery(ep, magnet.Trackers)
	disc.Locate = book.locate
	c, err := NewClient(store, disc, EndpointDialer(ep), Policy{})
	if err != nil {
		return err
	}
	return c.Get(ctx, magnet, os.Getenv("TORRENTIROH_OUT"), GetOptions{})
}

// readAddressBook loads the key-to-address mapping that stands in for an
// address-lookup service.
func readAddressBook(path string) (*addressBook, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	book := newAddressBook()
	for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		if line == "" {
			continue
		}
		addr, err := decodeAddrText(line)
		if err != nil {
			return nil, err
		}
		book.add(addr)
	}
	return book, nil
}
