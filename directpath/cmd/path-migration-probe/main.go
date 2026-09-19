// Command path-migration-probe measures what a QUIC path migration costs a
// latency-sensitive protocol.
//
// It brings up two iroh endpoints that reach each other two ways: a custom UDP
// transport on loopback, which becomes the direct path, and a relay server,
// which becomes the fallback. Once the direct path is validated and selected
// it drives a continuous request/response exchange, blackholes the direct
// transport to force a direct-to-relay migration, then restores it to force
// the migration back.
//
// Each observation records every path's RTT, all four connection RTT
// estimates, and the change in probe-timeout and spurious-loss counters since
// the previous sample. Probe timeouts, not RTT, are the QUIC-layer event a
// consensus election timeout races, so they are the headline number.
//
// The run needs a reachable relay server. Without one there is nothing to
// migrate to and the probe reports that instead of guessing.
package main

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/relay"
)

const (
	alpn        = "path-migration-probe/1"
	transportID = 0x706d6967 // "pmig"
	pingSize    = 64
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("path-migration-probe: ")
	if err := run(context.Background(), os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

type config struct {
	mode      string
	settle    time.Duration
	relayHold time.Duration
	recover   time.Duration
	interval  time.Duration
	ping      time.Duration
	factor    float64
	jsonl     string
	summary   string
	timeout   time.Duration
	netReport bool
	relayOnly bool
}

func run(ctx context.Context, args []string) error {
	var cfg config
	fs := flag.NewFlagSet("path-migration-probe", flag.ContinueOnError)
	fs.StringVar(&cfg.mode, "mode", modeBlackhole, "blackhole, upgrade, or fallback; see the README")
	fs.DurationVar(&cfg.settle, "settle", 5*time.Second, "traffic to run on the direct path before forcing a migration")
	fs.DurationVar(&cfg.relayHold, "relay-hold", 15*time.Second, "time to hold the direct path blackholed")
	fs.DurationVar(&cfg.recover, "recover", 20*time.Second, "time to observe after restoring the direct path")
	fs.DurationVar(&cfg.interval, "interval", directpath.DefaultWatchInterval, "path and statistics sampling interval")
	fs.DurationVar(&cfg.ping, "ping", 5*time.Millisecond, "request interval for the application traffic")
	fs.Float64Var(&cfg.factor, "factor", directpath.DefaultElevationFactor, "multiple of the baseline minimum RTT counted as elevated")
	fs.StringVar(&cfg.jsonl, "jsonl", "", "write the observation stream to this file as JSON lines")
	fs.StringVar(&cfg.summary, "summary-json", "", "write the summary to this file as JSON")
	fs.DurationVar(&cfg.timeout, "timeout", 5*time.Minute, "overall run timeout")
	fs.BoolVar(&cfg.netReport, "net-report", true, "run net report; without it no direct path forms at all")
	fs.BoolVar(&cfg.relayOnly, "relay-only", false, "dial only the relay URL, so the connection establishes on the relay path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if cfg.ping <= 0 {
		return errors.New("ping interval must be positive")
	}
	ctx, cancel := context.WithTimeout(ctx, cfg.timeout)
	defer cancel()
	switch cfg.mode {
	case modeBlackhole:
		return blackhole(ctx, cfg)
	case modeUpgrade:
		return upgrade(ctx, cfg)
	case modeFallback:
		return fallback(ctx, cfg)
	default:
		return fmt.Errorf("unknown mode %q", cfg.mode)
	}
}

const (
	// modeBlackhole blackholes the direct transport to force a migration away
	// from it, then restores it.
	modeBlackhole = "blackhole"
	// modeUpgrade observes the relay-to-direct upgrade a connection performs
	// on its own, which is the migration an unmodified endpoint actually makes.
	modeUpgrade = "upgrade"
	// modeFallback establishes over a relay, lets the connection migrate to a
	// direct route the probe owns, then blackholes that route to see whether
	// the connection falls back to the relay it is still holding.
	modeFallback = "fallback"
)

// netReportOption selects net report. Net report is what seeds the QUIC NAT
// traversal candidate exchange: with it off, no direct path forms at all, even
// when the peer has pinned a reachable external address.
func netReportOption(cfg config) iroh.Option {
	if cfg.netReport {
		return iroh.WithNetReport()
	}
	return iroh.WithoutNetReport()
}

// fallback measures whether a connection that holds a validated relay path
// returns to it when its selected direct route stops delivering packets.
//
// The direct route is a loopback forwarder the probe owns. Net reports are off
// and both endpoints bind to unspecified addresses, so the only NAT traversal
// candidate either peer advertises is the forwarder address pinned with
// AddExternalAddr. That makes the direct route blackholable without touching
// either endpoint's socket.
func fallback(ctx context.Context, cfg config) error {
	server, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithRelayMode(relay.ModeDefault()),
		netReportOption(cfg),
	)
	if err != nil {
		return fmt.Errorf("bind server: %w", err)
	}
	defer server.Shutdown(context.Background())
	client, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithRelayMode(relay.ModeDefault()),
		netReportOption(cfg),
		iroh.WithRelayFirstDial(),
	)
	if err != nil {
		return fmt.Errorf("bind client: %w", err)
	}
	defer client.Shutdown(context.Background())

	local := server.LocalAddr()
	fwd, err := newForwarder(&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(local.Port())})
	if err != nil {
		return err
	}
	defer fwd.Close()
	go fwd.serve()
	server.AddExternalAddr(fwd.addr().AddrPort())
	log.Printf("direct route via forwarder %v to server %v", fwd.addr(), local)

	serverAddr, err := waitAddr(ctx, server, false)
	if err != nil {
		return err
	}
	if cfg.relayOnly {
		serverAddr = relayOnlyAddr(serverAddr)
	}
	log.Printf("dialing %v", serverAddr)
	go serve(ctx, server)

	conn, err := client.Connect(ctx, serverAddr, alpn)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	run, err := startRun(ctx, conn, cfg)
	if err != nil {
		return err
	}
	defer run.stop()

	trafficCtx, stopTraffic := context.WithCancel(ctx)
	defer stopTraffic()
	trafficErr := make(chan error, 1)
	go func() { trafficErr <- drive(trafficCtx, stream, cfg.ping) }()

	run.watcher.Mark("connected")
	if err := waitDirectSelected(ctx, conn, 120*time.Second); err != nil {
		return err
	}
	run.watcher.Mark("direct-selected")
	if err := wait(ctx, cfg.settle); err != nil {
		return err
	}

	logCounts(fwd, "before blackhole")
	run.watcher.Mark("force-relay")
	fwd.block(true)
	log.Printf("direct route blackholed")
	if err := wait(ctx, cfg.relayHold); err != nil {
		return err
	}
	logCounts(fwd, "after blackhole")
	run.watcher.Mark("force-direct")
	fwd.block(false)
	log.Printf("direct route restored")
	if err := wait(ctx, cfg.recover); err != nil {
		return err
	}

	logCounts(fwd, "after recovery")
	stopTraffic()
	awaitTraffic(trafficErr)
	return run.report(cfg)
}

// logCounts reports the forwarder's datagram counters, which tell whether the
// route the probe owns is actually carrying the connection.
func logCounts(f *forwarder, when string) {
	out, back, dropped := f.counts()
	log.Printf("forwarder %s: to-server=%d to-peer=%d dropped=%d", when, out, back, dropped)
}

// upgrade measures the relay-to-direct migration a connection makes by itself.
// Both endpoints keep their IP transports, so the connection opens a relay
// path and direct paths together and selects between them.
func upgrade(ctx context.Context, cfg config) error {
	server, err := iroh.Bind(ctx, iroh.WithALPNs(alpn), iroh.WithRelayMode(relay.ModeDefault()))
	if err != nil {
		return fmt.Errorf("bind server: %w", err)
	}
	defer server.Shutdown(context.Background())
	client, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithRelayMode(relay.ModeDefault()),
		iroh.WithRelayFirstDial(),
	)
	if err != nil {
		return fmt.Errorf("bind client: %w", err)
	}
	defer client.Shutdown(context.Background())

	serverAddr, err := waitAddr(ctx, server, false)
	if err != nil {
		return err
	}
	log.Printf("server addr %v", serverAddr)
	go serve(ctx, server)

	conn, err := client.Connect(ctx, serverAddr, alpn)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.CloseWithError(0, "")
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	run, err := startRun(ctx, conn, cfg)
	if err != nil {
		return err
	}
	defer run.stop()

	trafficCtx, stopTraffic := context.WithCancel(ctx)
	defer stopTraffic()
	trafficErr := make(chan error, 1)
	go func() { trafficErr <- drive(trafficCtx, stream, cfg.ping) }()

	run.watcher.Mark("connected")
	if err := wait(ctx, cfg.settle+cfg.recover); err != nil {
		return err
	}
	stopTraffic()
	awaitTraffic(trafficErr)
	return run.report(cfg)
}

// measurement holds the observation stream of one run.
type measurement struct {
	watcher   *directpath.PathWatcher
	stopWatch context.CancelFunc
	collected chan []directpath.Observation
}

func startRun(ctx context.Context, conn *iroh.Conn, cfg config) (*measurement, error) {
	watcher, err := directpath.NewPathWatcher(conn, cfg.interval)
	if err != nil {
		return nil, err
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	obsCh, err := watcher.Watch(watchCtx)
	if err != nil {
		stopWatch()
		return nil, err
	}
	collected := make(chan []directpath.Observation, 1)
	go collect(obsCh, cfg.jsonl, collected)
	return &measurement{watcher: watcher, stopWatch: stopWatch, collected: collected}, nil
}

func (m *measurement) stop() { m.stopWatch() }

func (m *measurement) report(cfg config) error {
	m.stopWatch()
	summary, err := directpath.Summarize(<-m.collected, cfg.factor)
	if err != nil {
		return err
	}
	if err := summary.WriteText(os.Stdout); err != nil {
		return err
	}
	if cfg.summary == "" {
		return nil
	}
	return writeJSONFile(cfg.summary, summary)
}

// awaitTraffic waits briefly for the traffic goroutine. A blackholed run can
// leave the last request blocked in the stream, and the summary must not wait
// on it.
func awaitTraffic(trafficErr <-chan error) {
	select {
	case err := <-trafficErr:
		if err != nil {
			log.Printf("traffic stopped: %v", err)
		}
	case <-time.After(2 * time.Second):
		log.Printf("traffic did not stop cleanly")
	}
}

// blackhole measures what happens when the only direct path stops delivering
// packets: it drops every packet on the client's direct transport, holds that
// for relayHold, then restores it.
func blackhole(ctx context.Context, cfg config) error {
	serverGate, err := newGate(transportID)
	if err != nil {
		return err
	}
	defer serverGate.Close()
	clientGate, err := newGate(transportID)
	if err != nil {
		return err
	}
	defer clientGate.Close()

	server, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithCustomTransport(serverGate),
		iroh.WithoutIPTransports(),
		iroh.WithRelayMode(relay.ModeDefault()),
	)
	if err != nil {
		return fmt.Errorf("bind server: %w", err)
	}
	defer server.Shutdown(context.Background())
	client, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithCustomTransport(clientGate),
		iroh.WithoutIPTransports(),
		iroh.WithRelayMode(relay.ModeDefault()),
		// Dial through the relay first so the connection holds an open relay
		// path to migrate to, not only a relay-coordinated direct path.
		iroh.WithRelayFirstDial(),
	)
	if err != nil {
		return fmt.Errorf("bind client: %w", err)
	}
	defer client.Shutdown(context.Background())

	serverAddr, err := waitAddr(ctx, server, true)
	if err != nil {
		return err
	}
	if cfg.relayOnly {
		serverAddr = relayOnlyAddr(serverAddr)
	}
	log.Printf("server addr %v", serverAddr)

	go serve(ctx, server)

	conn, err := client.Connect(ctx, serverAddr, alpn)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.CloseWithError(0, "")

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return fmt.Errorf("open stream: %w", err)
	}
	defer stream.Close()

	// Observe from the first exchange so the record shows every path the
	// connection ever opened, including one that closes before the forced
	// migration.
	run, err := startRun(ctx, conn, cfg)
	if err != nil {
		return err
	}
	defer run.stop()

	// One request/response round before the measurement so both directions
	// have carried application data and every path has an RTT sample.
	if err := exchange(stream, 0); err != nil {
		return fmt.Errorf("first exchange: %w", err)
	}
	if err := waitDirectSelected(ctx, conn, 120*time.Second); err != nil {
		return err
	}

	trafficCtx, stopTraffic := context.WithCancel(ctx)
	defer stopTraffic()
	trafficErr := make(chan error, 1)
	go func() { trafficErr <- drive(trafficCtx, stream, cfg.ping) }()

	run.watcher.Mark("baseline")
	if err := wait(ctx, cfg.settle); err != nil {
		return err
	}
	run.watcher.Mark("force-relay")
	clientGate.Block(true)
	log.Printf("direct transport blackholed")
	if err := wait(ctx, cfg.relayHold); err != nil {
		return err
	}
	run.watcher.Mark("force-direct")
	clientGate.Block(false)
	log.Printf("direct transport restored")
	if err := wait(ctx, cfg.recover); err != nil {
		return err
	}

	stopTraffic()
	awaitTraffic(trafficErr)
	return run.report(cfg)
}

func collect(obsCh <-chan directpath.Observation, path string, out chan<- []directpath.Observation) {
	var enc *json.Encoder
	if path != "" {
		f, err := os.Create(path)
		if err != nil {
			log.Printf("create observation file: %v", err)
		} else {
			defer f.Close()
			enc = json.NewEncoder(f)
		}
	}
	var obs []directpath.Observation
	for o := range obsCh {
		obs = append(obs, o)
		if enc != nil {
			if err := enc.Encode(o); err != nil {
				log.Printf("write observation: %v", err)
				enc = nil
			}
		}
	}
	out <- obs
}

func wait(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// waitAddr returns ep's address once it advertises a relay URL, and a custom
// address too when custom is true, so a dialer has both a direct candidate and
// a fallback.
func waitAddr(ctx context.Context, ep *iroh.Endpoint, custom bool) (netaddr.EndpointAddr, error) {
	deadline := time.Now().Add(60 * time.Second)
	for {
		addr := ep.Addr()
		if len(addr.RelayURLs()) != 0 && (!custom || hasCustomAddr(addr)) {
			return addr, nil
		}
		if time.Now().After(deadline) {
			return netaddr.EndpointAddr{}, fmt.Errorf("endpoint did not advertise a dialable address set: %v", addr)
		}
		if err := wait(ctx, 200*time.Millisecond); err != nil {
			return netaddr.EndpointAddr{}, err
		}
	}
}

func hasCustomAddr(addr netaddr.EndpointAddr) bool {
	for _, a := range addr.Addrs() {
		if custom, ok := a.(netaddr.CustomAddr); ok && custom.ID() == transportID {
			return true
		}
	}
	return false
}

func waitDirectSelected(ctx context.Context, conn *iroh.Conn, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		for _, p := range conn.Paths() {
			if p.Validated && p.Selected && !p.Relayed {
				return nil
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("no direct path was selected: %v", conn.Paths())
		}
		if err := wait(ctx, 100*time.Millisecond); err != nil {
			return err
		}
	}
}

func serve(ctx context.Context, ep *iroh.Endpoint) {
	conn, err := ep.Accept(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("accept: %v", err)
		}
		return
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("accept stream: %v", err)
		}
		return
	}
	defer stream.Close()
	buf := make([]byte, pingSize)
	for {
		if _, err := io.ReadFull(stream, buf); err != nil {
			if ctx.Err() == nil && !errors.Is(err, io.EOF) {
				log.Printf("server read: %v", err)
			}
			return
		}
		if _, err := stream.Write(buf); err != nil {
			if ctx.Err() == nil {
				log.Printf("server write: %v", err)
			}
			return
		}
	}
}

// drive sends one request every interval and reads its echo, so the
// connection keeps producing RTT samples and loss signals for the whole run.
func drive(ctx context.Context, stream *iroh.Stream, interval time.Duration) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	var seq uint64
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := exchange(stream, seq); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		seq++
	}
}

func exchange(stream *iroh.Stream, seq uint64) error {
	req := make([]byte, pingSize)
	binary.LittleEndian.PutUint64(req, seq)
	if _, err := stream.Write(req); err != nil {
		return fmt.Errorf("write request %d: %w", seq, err)
	}
	resp := make([]byte, pingSize)
	if _, err := io.ReadFull(stream, resp); err != nil {
		return fmt.Errorf("read response %d: %w", seq, err)
	}
	if got := binary.LittleEndian.Uint64(resp); got != seq {
		return fmt.Errorf("response %d out of order, got %d", seq, got)
	}
	return nil
}

func writeJSONFile(path string, v any) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// gate is a custom transport that can blackhole its link. Blocking drops
// packets in both directions and reports sends as delivered, so the peer sees
// a silent path rather than a local error, which is what forces QUIC to
// migrate.
type gate struct {
	*directpath.UDPTransport
	blocked atomic.Bool
}

func newGate(id uint64) (*gate, error) {
	tx, err := directpath.NewUDPTransport(id, directpath.Thunderbolt, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, fmt.Errorf("open direct transport: %w", err)
	}
	return &gate{UDPTransport: tx}, nil
}

func (g *gate) Block(blocked bool) { g.blocked.Store(blocked) }

func (g *gate) Send(remote netaddr.CustomAddr, local *netaddr.CustomAddr, p []byte) bool {
	return g.SendPacket(remote, local, p)
}

func (g *gate) SendPacket(remote netaddr.CustomAddr, local *netaddr.CustomAddr, p []byte) bool {
	if g.blocked.Load() {
		return true
	}
	return g.UDPTransport.SendPacket(remote, local, p)
}

func (g *gate) Serve(ctx context.Context, recv func(iroh.CustomDatagram) bool) {
	g.ServePackets(ctx, func(packet iroh.Packet) bool {
		defer packet.Free()
		return recv(iroh.CustomDatagram{
			Remote:   packet.Remote,
			Local:    packet.Local,
			HasLocal: packet.HasLocal,
			Data:     packet.Data,
		})
	})
}

func (g *gate) ServePackets(ctx context.Context, recv func(iroh.Packet) bool) {
	g.UDPTransport.ServePackets(ctx, func(packet iroh.Packet) bool {
		if g.blocked.Load() {
			packet.Free()
			return true
		}
		return recv(packet)
	})
}

// relayOnlyAddr strips every direct candidate from addr, leaving one relay
// URL, so a dial must establish the connection on the relay path.
func relayOnlyAddr(addr netaddr.EndpointAddr) netaddr.EndpointAddr {
	out := netaddr.NewEndpointAddr(addr.ID)
	for _, u := range addr.RelayURLs() {
		return out.WithRelayURL(u)
	}
	return out
}
