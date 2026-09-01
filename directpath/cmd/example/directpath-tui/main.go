// Command directpath-tui discovers local direct-path peers and measures
// custom-transport throughput between copies of itself.
//
// Run the command on two or more Macs connected by AWDL or Thunderbolt. Each copy
// advertises its custom Iroh addresses with local multicast, accepts the
// other end of a test automatically, and displays the selected link and a
// rolling bandwidth estimate. Discovery is unauthenticated; the test stream
// is authenticated by Iroh and uses neither IP nor relay endpoint transports.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const (
	alpn          = "directpath-tui/1"
	defaultPort   = 49500
	ipv4Group     = "239.192.0.4"
	ipv6Group     = "ff02::d1a7"
	refreshPeriod = time.Second
	localNetwork  = directpath.LinkKind("local")
)

type config struct {
	port        int
	payload     int64
	testEvery   time.Duration
	evidenceDir string
	localBind   string
	tailscale   []string
}

type offer struct {
	Kind          directpath.LinkKind `json:"kind"`
	Interface     string              `json:"interface"`
	EndpointID    string              `json:"endpoint_id"`
	CustomAddress string              `json:"custom_address"`
}

// advertisement contains only public, dialable custom-path coordinates.
// Its contents are a discovery hint, not an authorization token.
type advertisement struct {
	Version int       `json:"version"`
	Node    string    `json:"node"`
	Name    string    `json:"name"`
	Seen    time.Time `json:"seen"`
	Offers  []offer   `json:"offers"`
}

type transport struct {
	kind      directpath.LinkKind
	iface     net.Interface
	tx        *directpath.UDPTransport
	ep        *iroh.Endpoint
	offer     offer
	broadcast net.IP
}

type peer struct {
	ad             advertisement
	firstSeen      time.Time
	lastSeen       time.Time
	selected       directpath.LinkKind
	status         string
	lastTest       time.Time
	bytes          int64
	started        time.Time
	finished       time.Time
	bytesPerSecond float64
	inFlight       bool
}

type testRecord struct {
	ObservedAt         time.Time           `json:"observed_at"`
	Role               string              `json:"role"`
	Peer               string              `json:"peer"`
	Kind               directpath.LinkKind `json:"kind"`
	PayloadBytes       int64               `json:"payload_bytes"`
	Elapsed            time.Duration       `json:"elapsed"`
	BytesPerSecond     float64             `json:"bytes_per_second"`
	SelectedCustomPath bool                `json:"selected_custom_path"`
	Verdict            string              `json:"verdict"`
	Error              string              `json:"error,omitempty"`
}

type app struct {
	config config
	node   string
	name   string

	mu         sync.Mutex
	transports map[directpath.LinkKind]*transport
	peers      map[string]*peer
	errors     []string
}

func main() {
	if err := directpath.StartMacApp("DirectPath TUI", "com.tmc.directpath.tui"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string, output io.Writer) error {
	fs := flag.NewFlagSet("directpath-tui", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	port := fs.Int("port", defaultPort, "local multicast discovery port")
	payload := fs.Int64("bytes", 32<<20, "bytes in each automatic throughput test")
	testEvery := fs.Duration("test-every", 15*time.Second, "minimum time between tests of one peer")
	duration := fs.Duration("duration", 0, "optional total run time")
	evidenceDir := fs.String("evidence-dir", defaultEvidenceDir(), "directory for test records")
	localBind := fs.String("local-bind", "", "optional numeric IPv4 address and port for LAN peers")
	tailscalePeers := fs.String("tailscale-peers", "", "comma-separated MagicDNS names or Tailnet IP addresses for discovery")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *port < 1 || *port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if *payload <= 0 {
		return errors.New("bytes must be positive")
	}
	if *testEvery <= 0 {
		return errors.New("test-every must be positive")
	}
	if *duration < 0 {
		return errors.New("duration must not be negative")
	}
	tailscale, err := splitPeers(*tailscalePeers)
	if err != nil {
		return err
	}
	if *duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, *duration)
		defer cancel()
	}
	node, err := randomNode()
	if err != nil {
		return err
	}
	name, err := os.Hostname()
	if err != nil {
		return fmt.Errorf("hostname: %w", err)
	}
	a := &app{
		config:     config{port: *port, payload: *payload, testEvery: *testEvery, evidenceDir: *evidenceDir, localBind: *localBind, tailscale: tailscale},
		node:       node,
		name:       name,
		transports: make(map[directpath.LinkKind]*transport),
		peers:      make(map[string]*peer),
	}
	if err := a.openTransports(ctx); err != nil {
		return err
	}
	defer a.close()
	a.startDiscovery(ctx)
	a.startInput(ctx)
	a.render(output)
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			fmt.Fprint(output, "\x1b[0m\n")
			return nil
		case <-ticker.C:
			a.maybeStartTests(ctx)
			a.render(output)
		}
	}
}

func defaultEvidenceDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "directpath-evidence"
	}
	return filepath.Join(home, "tmp", "directpath-tui")
}

func randomNode() (string, error) {
	var value [8]byte
	if _, err := rand.Read(value[:]); err != nil {
		return "", fmt.Errorf("random node id: %w", err)
	}
	return hex.EncodeToString(value[:]), nil
}

func (a *app) openTransports(ctx context.Context) error {
	inventory, err := directpath.Discover(ctx)
	if err != nil {
		return err
	}
	for _, link := range inventory.Links {
		if link.State != directpath.Available || link.Kind == directpath.RDMA {
			continue
		}
		if _, ok := a.transports[link.Kind]; ok {
			continue
		}
		addr, iface, err := bindAddress(link)
		if err != nil {
			a.addError(fmt.Sprintf("%s: %v", link.Kind, err))
			continue
		}
		a.addTransport(ctx, link.Kind, iface, addr, nil)
	}
	if a.config.localBind != "" {
		addr, iface, broadcast, err := localBindAddress(a.config.localBind)
		if err != nil {
			a.addError(fmt.Sprintf("local: %v", err))
		} else {
			a.addTransport(ctx, localNetwork, iface, addr, broadcast)
		}
	}
	if len(a.transports) == 0 {
		return errors.New("no AWDL or Thunderbolt address can host a custom transport")
	}
	return nil
}

func (a *app) addTransport(ctx context.Context, kind directpath.LinkKind, iface net.Interface, addr *net.UDPAddr, broadcast net.IP) {
	if _, ok := a.transports[kind]; ok {
		return
	}
	id := transportID(kind)
	tx, err := directpath.NewUDPTransportOnInterface(id, kind, addr, iface.Name)
	if err != nil {
		a.addError(fmt.Sprintf("%s: %v", kind, err))
		return
	}
	ep, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithCustomTransport(tx),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		tx.Close()
		a.addError(fmt.Sprintf("%s endpoint: %v", kind, err))
		return
	}
	custom, err := customAddress(ep.Addr(), id)
	if err != nil {
		ep.Shutdown(context.Background())
		tx.Close()
		a.addError(fmt.Sprintf("%s advertisement: %v", kind, err))
		return
	}
	t := &transport{
		kind:      kind,
		iface:     iface,
		tx:        tx,
		ep:        ep,
		offer:     offer{Kind: kind, Interface: iface.Name, EndpointID: ep.ID().String(), CustomAddress: custom.String()},
		broadcast: broadcast,
	}
	a.transports[kind] = t
	go a.accept(ctx, t)
}

func bindAddress(link directpath.Link) (*net.UDPAddr, net.Interface, error) {
	iface, err := net.InterfaceByName(link.Interface)
	if err != nil {
		return nil, net.Interface{}, fmt.Errorf("interface %q: %w", link.Interface, err)
	}
	for _, wantIPv4 := range []bool{link.Kind == directpath.Thunderbolt, link.Kind != directpath.Thunderbolt} {
		for _, text := range link.Addresses {
			ip, _, err := net.ParseCIDR(text)
			if err != nil || ip == nil || ip.IsUnspecified() || (ip.To4() != nil) != wantIPv4 {
				continue
			}
			zone := ""
			if ip.To4() == nil && ip.IsLinkLocalUnicast() {
				zone = iface.Name
			}
			return &net.UDPAddr{IP: ip, Zone: zone}, *iface, nil
		}
	}
	return nil, net.Interface{}, errors.New("interface has no concrete IP address")
}

func localBindAddress(text string) (*net.UDPAddr, net.Interface, net.IP, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil {
		return nil, net.Interface{}, nil, fmt.Errorf("parse local bind address: %w", err)
	}
	port, err := net.LookupPort("udp", portText)
	if err != nil {
		return nil, net.Interface{}, nil, fmt.Errorf("parse local bind port: %w", err)
	}
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() == nil || ip.IsUnspecified() {
		return nil, net.Interface{}, nil, errors.New("local bind must use a concrete IPv4 address")
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, net.Interface{}, nil, fmt.Errorf("list interfaces: %w", err)
	}
	for _, iface := range ifaces {
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			candidate, network, err := net.ParseCIDR(addr.String())
			if err == nil && candidate.Equal(ip) {
				return &net.UDPAddr{IP: ip, Port: port}, iface, directedBroadcast(network), nil
			}
		}
	}
	return nil, net.Interface{}, nil, errors.New("local bind address is not assigned to an interface")
}

func directedBroadcast(network *net.IPNet) net.IP {
	if network == nil {
		return nil
	}
	ip := network.IP.To4()
	mask := network.Mask
	if ip == nil || len(mask) != net.IPv4len {
		return nil
	}
	broadcast := make(net.IP, net.IPv4len)
	for i := range broadcast {
		broadcast[i] = ip[i] | ^mask[i]
	}
	return broadcast
}

func transportID(kind directpath.LinkKind) uint64 {
	switch kind {
	case directpath.AWDL:
		return 0x4157444c
	case directpath.Thunderbolt:
		return 0x54424f4c54
	case localNetwork:
		return 0x4c4f43414c
	default:
		return 0
	}
}

func customAddress(addr netaddr.EndpointAddr, id uint64) (netaddr.CustomAddr, error) {
	for _, candidate := range addr.Addrs() {
		custom, ok := candidate.(netaddr.CustomAddr)
		if ok && custom.ID() == id {
			return custom, nil
		}
	}
	return netaddr.CustomAddr{}, fmt.Errorf("endpoint did not advertise custom transport %d", id)
}

func (a *app) close() {
	for _, t := range a.transports {
		t.ep.Shutdown(context.Background())
		t.tx.Close()
	}
}

func (a *app) accept(ctx context.Context, t *transport) {
	for {
		conn, err := t.ep.Accept(ctx)
		if err != nil {
			return
		}
		go a.serve(ctx, t, conn)
	}
}

func (a *app) serve(ctx context.Context, t *transport, conn *iroh.Conn) {
	defer conn.Close()
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	defer stream.Close()
	var header [8]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint64(header[:])
	if n > 1<<34 {
		return
	}
	started := time.Now()
	written, err := io.CopyN(io.Discard, stream, int64(n))
	if err != nil || written != int64(n) {
		return
	}
	if _, err := stream.Write(header[:]); err != nil {
		return
	}
	a.record(testRecord{
		ObservedAt: time.Now().UTC(), Role: "receive", Peer: conn.RemoteID().String(),
		Kind: t.kind, PayloadBytes: int64(n), Elapsed: time.Since(started),
		BytesPerSecond:     rate(int64(n), time.Since(started)),
		SelectedCustomPath: selectedCustomPath(conn, transportID(t.kind)), Verdict: "PASS",
	})
}

func (a *app) startDiscovery(ctx context.Context) {
	if local := a.transports[localNetwork]; local != nil {
		go a.announce(ctx, local)
		go a.discover(ctx, local)
		return
	}
	for _, t := range a.transports {
		go a.announce(ctx, t)
		go a.discover(ctx, t)
	}
}

func (a *app) announce(ctx context.Context, t *transport) {
	ticker := time.NewTicker(refreshPeriod)
	defer ticker.Stop()
	for {
		if err := a.sendAdvertisement(t); err != nil {
			a.addError(fmt.Sprintf("%s discovery send: %v", t.kind, err))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (a *app) sendAdvertisement(t *transport) error {
	a.mu.Lock()
	offers := make([]offer, 0, len(a.transports))
	for _, candidate := range a.transports {
		offers = append(offers, candidate.offer)
	}
	a.mu.Unlock()
	sort.Slice(offers, func(i, j int) bool { return offers[i].Kind < offers[j].Kind })
	data, err := json.Marshal(advertisement{Version: 1, Node: a.node, Name: a.name, Seen: time.Now().UTC(), Offers: offers})
	if err != nil {
		return err
	}
	localErr := a.sendLocalAdvertisement(t, data)
	tailscaleErr := a.sendTailscaleAdvertisement(data)
	return errors.Join(localErr, tailscaleErr)
}

func (a *app) sendLocalAdvertisement(t *transport, data []byte) error {
	conn, err := net.ListenUDP(networkFor(t.kind), &net.UDPAddr{IP: t.txLocalIP(), Zone: zoneFor(t)})
	if err != nil {
		return fmt.Errorf("open sender: %w", err)
	}
	defer conn.Close()
	destination := multicastGroup(t.kind, a.config.port, t.iface.Name)
	if t.kind == localNetwork {
		if t.broadcast == nil {
			return errors.New("local discovery broadcast is unavailable")
		}
		if err := enableBroadcast(conn); err != nil {
			return err
		}
		destination = &net.UDPAddr{IP: t.broadcast, Port: a.config.port}
	}
	if _, err := conn.WriteToUDP(data, destination); err != nil {
		return fmt.Errorf("write: %w", err)
	}
	return nil
}

// sendTailscaleAdvertisement sends discovery data over the Tailnet. It does
// not add a Tailscale address to an endpoint offer, so transfers remain on the
// selected custom transport.
func (a *app) sendTailscaleAdvertisement(data []byte) error {
	for _, peer := range a.config.tailscale {
		addr, err := net.ResolveUDPAddr("udp", peer)
		if err != nil {
			return fmt.Errorf("resolve tailscale peer %q: %w", peer, err)
		}
		conn, err := net.DialUDP("udp", nil, addr)
		if err != nil {
			return fmt.Errorf("dial tailscale peer %q: %w", peer, err)
		}
		_, err = conn.Write(data)
		closeErr := conn.Close()
		if err != nil {
			return fmt.Errorf("write tailscale peer %q: %w", peer, err)
		}
		if closeErr != nil {
			return fmt.Errorf("close tailscale peer %q: %w", peer, closeErr)
		}
	}
	return nil
}

func splitPeers(text string) ([]string, error) {
	if text == "" {
		return nil, nil
	}
	var peers []string
	for _, peer := range strings.Split(text, ",") {
		peer = strings.TrimSpace(peer)
		if peer == "" {
			return nil, errors.New("tailscale peers contains an empty entry")
		}
		if _, _, err := net.SplitHostPort(peer); err != nil {
			peer = net.JoinHostPort(peer, strconv.Itoa(defaultPort))
		}
		peers = append(peers, peer)
	}
	return peers, nil
}

func enableBroadcast(conn *net.UDPConn) error {
	raw, err := conn.SyscallConn()
	if err != nil {
		return fmt.Errorf("access discovery socket: %w", err)
	}
	var socketErr error
	if err := raw.Control(func(fd uintptr) {
		socketErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1)
	}); err != nil {
		return fmt.Errorf("configure discovery socket: %w", err)
	}
	if socketErr != nil {
		return fmt.Errorf("enable discovery broadcast: %w", socketErr)
	}
	return nil
}

func (t *transport) txLocalIP() net.IP {
	for _, addr := range t.ep.Addr().Addrs() {
		custom, ok := addr.(netaddr.CustomAddr)
		if !ok || custom.ID() != transportID(t.kind) {
			continue
		}
		udp, err := parseCustomAddress(custom)
		if err == nil {
			return udp.IP
		}
	}
	return nil
}

func zoneFor(t *transport) string {
	if t.kind == directpath.AWDL {
		return t.iface.Name
	}
	return ""
}

func multicastGroup(kind directpath.LinkKind, port int, zone string) *net.UDPAddr {
	if kind == directpath.AWDL {
		return &net.UDPAddr{IP: net.ParseIP(ipv6Group), Port: port, Zone: zone}
	}
	return &net.UDPAddr{IP: net.ParseIP(ipv4Group), Port: port}
}

func networkFor(kind directpath.LinkKind) string {
	if kind == directpath.AWDL {
		return "udp6"
	}
	return "udp4"
}

func (a *app) discover(ctx context.Context, t *transport) {
	if t.kind == localNetwork {
		a.discoverBroadcast(ctx)
		return
	}
	group := multicastGroup(t.kind, a.config.port, t.iface.Name)
	conn, err := net.ListenMulticastUDP(networkFor(t.kind), &t.iface, group)
	if err != nil {
		a.addError(fmt.Sprintf("%s discovery receive: %v", t.kind, err))
		return
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	buf := make([]byte, 64<<10)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var ad advertisement
		if err := json.Unmarshal(buf[:n], &ad); err != nil || ad.Version != 1 || ad.Node == "" || ad.Node == a.node {
			continue
		}
		a.notePeer(ad)
	}
}

func (a *app) discoverBroadcast(ctx context.Context) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: a.config.port})
	if err != nil {
		a.addError(fmt.Sprintf("local discovery receive: %v", err))
		return
	}
	defer conn.Close()
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	a.readAdvertisements(conn)
}

func (a *app) readAdvertisements(conn *net.UDPConn) {
	buf := make([]byte, 64<<10)
	for {
		n, _, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		var ad advertisement
		if err := json.Unmarshal(buf[:n], &ad); err != nil || ad.Version != 1 || ad.Node == "" || ad.Node == a.node {
			continue
		}
		a.notePeer(ad)
	}
}

func (a *app) notePeer(ad advertisement) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[ad.Node]
	if p == nil {
		p = &peer{firstSeen: time.Now()}
		a.peers[ad.Node] = p
	}
	p.ad = ad
	p.lastSeen = time.Now()
	p.selected = a.selectOfferLocked(ad)
	if p.selected == "" {
		p.status = "no common custom transport"
	} else if !p.inFlight {
		p.status = "ready"
	}
}

func (a *app) selectOfferLocked(ad advertisement) directpath.LinkKind {
	for _, kind := range []directpath.LinkKind{directpath.Thunderbolt, directpath.AWDL, localNetwork} {
		if a.transports[kind] == nil {
			continue
		}
		for _, remote := range ad.Offers {
			if remote.Kind == kind {
				return kind
			}
		}
	}
	return ""
}

func (a *app) maybeStartTests(ctx context.Context) {
	a.mu.Lock()
	now := time.Now()
	if a.hasInFlightLocked() {
		a.mu.Unlock()
		return
	}
	nodes := make([]string, 0, len(a.peers))
	for node := range a.peers {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	for _, node := range nodes {
		p := a.peers[node]
		if node >= a.node || p.selected == "" || p.inFlight || now.Sub(p.firstSeen) < 2*time.Second || now.Sub(p.lastTest) < a.config.testEvery {
			continue
		}
		p.inFlight = true
		p.started = now
		p.finished = time.Time{}
		p.bytes = 0
		p.bytesPerSecond = 0
		p.status = "testing"
		kind := p.selected
		a.mu.Unlock()
		go a.test(ctx, node, kind)
		return
	}
	a.mu.Unlock()
}

func (a *app) hasInFlightLocked() bool {
	for _, p := range a.peers {
		if p.inFlight {
			return true
		}
	}
	return false
}

func (a *app) test(ctx context.Context, node string, kind directpath.LinkKind) {
	a.mu.Lock()
	p := a.peers[node]
	if p == nil {
		a.mu.Unlock()
		return
	}
	ad := p.ad
	a.mu.Unlock()
	remote, ok := findOffer(ad.Offers, kind)
	if !ok {
		a.finishTest(node, errors.New("peer withdrew selected transport"))
		return
	}
	id, err := key.ParseEndpointID(remote.EndpointID)
	if err != nil {
		a.finishTest(node, fmt.Errorf("parse peer endpoint id: %w", err))
		return
	}
	custom, err := netaddr.ParseCustomAddr(remote.CustomAddress)
	if err != nil || custom.ID() != transportID(kind) {
		a.finishTest(node, errors.New("peer advertised an invalid custom address"))
		return
	}
	t := a.transports[kind]
	if t == nil {
		a.finishTest(node, errors.New("local transport disappeared"))
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := t.ep.Connect(ctx, netaddr.NewEndpointAddr(id).WithAddrs(custom), alpn)
	if err != nil {
		a.finishTest(node, fmt.Errorf("connect: %w", err))
		return
	}
	defer conn.Close()
	if !selectedCustomPath(conn, transportID(kind)) {
		a.finishTest(node, errors.New("connection did not select the advertised custom transport"))
		return
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		a.finishTest(node, fmt.Errorf("open stream: %w", err))
		return
	}
	defer stream.Close()
	var header [8]byte
	binary.BigEndian.PutUint64(header[:], uint64(a.config.payload))
	if _, err := stream.Write(header[:]); err != nil {
		a.finishTest(node, fmt.Errorf("write size: %w", err))
		return
	}
	buf := make([]byte, 64<<10)
	var sent int64
	for sent < a.config.payload {
		want := int64(len(buf))
		if remain := a.config.payload - sent; remain < want {
			want = remain
		}
		n, err := stream.Write(buf[:want])
		sent += int64(n)
		a.progress(node, sent)
		if err != nil {
			a.finishTest(node, fmt.Errorf("write payload: %w", err))
			return
		}
		if n == 0 {
			a.finishTest(node, io.ErrShortWrite)
			return
		}
	}
	if err := stream.Close(); err != nil {
		a.finishTest(node, fmt.Errorf("close stream: %w", err))
		return
	}
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		a.finishTest(node, fmt.Errorf("read acknowledgement: %w", err))
		return
	}
	if binary.BigEndian.Uint64(header[:]) != uint64(sent) {
		a.finishTest(node, errors.New("peer acknowledgement has the wrong byte count"))
		return
	}
	a.finishTest(node, nil)
}

func findOffer(offers []offer, kind directpath.LinkKind) (offer, bool) {
	for _, offer := range offers {
		if offer.Kind == kind {
			return offer, true
		}
	}
	return offer{}, false
}

func selectedCustomPath(conn *iroh.Conn, id uint64) bool {
	for _, path := range conn.Paths() {
		custom, ok := path.Addr.(netaddr.CustomAddr)
		if path.Selected && ok && custom.ID() == id {
			return true
		}
	}
	return false
}

func (a *app) progress(node string, bytes int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.peers[node]
	if p == nil || p.started.IsZero() {
		return
	}
	p.bytes = bytes
	p.bytesPerSecond = rate(bytes, time.Since(p.started))
}

func (a *app) finishTest(node string, testErr error) {
	a.mu.Lock()
	p := a.peers[node]
	if p == nil {
		a.mu.Unlock()
		return
	}
	now := time.Now()
	p.finished = now
	p.lastTest = now
	p.inFlight = false
	p.bytesPerSecond = rate(p.bytes, now.Sub(p.started))
	if testErr != nil {
		p.status = "FAIL: " + testErr.Error()
	} else {
		p.status = "PASS"
	}
	record := testRecord{ObservedAt: now.UTC(), Role: "dial", Peer: node, Kind: p.selected, PayloadBytes: p.bytes, Elapsed: now.Sub(p.started), BytesPerSecond: p.bytesPerSecond, SelectedCustomPath: testErr == nil, Verdict: verdict(testErr), Error: errorText(testErr)}
	a.mu.Unlock()
	a.record(record)
}

func (a *app) record(value testRecord) {
	if err := os.MkdirAll(a.config.evidenceDir, 0o755); err != nil {
		a.addError(fmt.Sprintf("create evidence directory: %v", err))
		return
	}
	name := fmt.Sprintf("directpath-tui-%s-%d.json", value.Role, value.ObservedAt.UnixNano())
	path := filepath.Join(a.config.evidenceDir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		a.addError(fmt.Sprintf("create evidence record: %v", err))
		return
	}
	defer f.Close()
	if err := json.NewEncoder(f).Encode(value); err != nil {
		a.addError(fmt.Sprintf("write evidence record: %v", err))
		return
	}
	if err := f.Sync(); err != nil {
		a.addError(fmt.Sprintf("sync evidence record: %v", err))
	}
}

func verdict(err error) string {
	if err == nil {
		return "PASS"
	}
	return "FAIL"
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func rate(bytes int64, elapsed time.Duration) float64 {
	if elapsed <= 0 {
		return 0
	}
	return float64(bytes) / elapsed.Seconds()
}

func (a *app) addError(text string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.errors) == 8 {
		copy(a.errors, a.errors[1:])
		a.errors = a.errors[:7]
	}
	a.errors = append(a.errors, text)
}

func (a *app) startInput(ctx context.Context) {
	go func() {
		reader := bufio.NewReader(os.Stdin)
		for {
			b, err := reader.ReadByte()
			if err != nil {
				return
			}
			if b == 'r' || b == 'R' {
				a.mu.Lock()
				for _, p := range a.peers {
					p.lastTest = time.Time{}
				}
				a.mu.Unlock()
			}
			select {
			case <-ctx.Done():
				return
			default:
			}
		}
	}()
}

func (a *app) render(w io.Writer) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fmt.Fprint(w, "\x1b[H\x1b[2J")
	fmt.Fprintf(w, "directpath-tui  host=%s  node=%s  go=%s\n", a.name, a.node, runtime.Version())
	fmt.Fprintf(w, "Discovery: multicast UDP port %d. Test: authenticated Iroh custom transport; IP and relay disabled.\n\n", a.config.port)
	fmt.Fprintln(w, "LOCAL LINKS")
	for _, kind := range []directpath.LinkKind{directpath.RDMA, directpath.Thunderbolt, directpath.AWDL, localNetwork} {
		t := a.transports[kind]
		if t == nil {
			if kind == directpath.RDMA {
				fmt.Fprintln(w, "  rdma         UNMEASURED  no RDMA PacketTransport backend")
			} else {
				fmt.Fprintf(w, "  %-12s unavailable\n", kind)
			}
			continue
		}
		fmt.Fprintf(w, "  %-12s ready  iface=%s endpoint=%s\n", kind, t.iface.Name, short(t.offer.EndpointID))
	}
	fmt.Fprintln(w, "\nPEERS")
	if len(a.peers) == 0 {
		fmt.Fprintln(w, "  waiting for a second copy of directpath-tui on the local link")
	}
	nodes := make([]string, 0, len(a.peers))
	for node := range a.peers {
		nodes = append(nodes, node)
	}
	sort.Strings(nodes)
	for _, node := range nodes {
		p := a.peers[node]
		age := time.Since(p.lastSeen).Truncate(time.Second)
		throughput := humanRate(p.bytesPerSecond)
		progress := fmt.Sprintf("%s / %s", humanBytes(p.bytes), humanBytes(a.config.payload))
		fmt.Fprintf(w, "  %-18s link=%-12s status=%-28s rate=%-12s bytes=%s seen=%s\n", p.ad.Name+"/"+short(node), none(p.selected), truncate(p.status, 28), throughput, progress, age)
	}
	if len(a.errors) != 0 {
		fmt.Fprintln(w, "\nRECENT LOCAL ERRORS")
		for _, err := range a.errors {
			fmt.Fprintf(w, "  %s\n", err)
		}
	}
	fmt.Fprintf(w, "\nEvidence: %s\n", a.config.evidenceDir)
	fmt.Fprintln(w, "Press r then Enter to run a new test immediately. Ctrl-C exits.")
}

func parseCustomAddress(addr netaddr.CustomAddr) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(string(addr.Data()))
	if err != nil {
		return nil, err
	}
	port, err := net.LookupPort("udp", portText)
	if err != nil {
		return nil, err
	}
	host, zone, _ := strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, errors.New("custom address has no IP")
	}
	return &net.UDPAddr{IP: ip, Port: port, Zone: zone}, nil
}

func none(kind directpath.LinkKind) string {
	if kind == "" {
		return "-"
	}
	return string(kind)
}

func short(value string) string {
	if len(value) <= 8 {
		return value
	}
	return value[:8]
}

func truncate(value string, n int) string {
	if len(value) <= n {
		return value
	}
	return value[:n-1] + "…"
}

func humanBytes(value int64) string {
	if value < 1024 {
		return fmt.Sprintf("%d B", value)
	}
	return fmt.Sprintf("%.1f MiB", float64(value)/(1<<20))
}

func humanRate(value float64) string {
	if value < 1024 {
		return fmt.Sprintf("%.0f B/s", value)
	}
	return fmt.Sprintf("%.1f MiB/s", value/(1<<20))
}
