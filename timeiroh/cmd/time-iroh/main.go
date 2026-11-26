// Time-iroh runs the timeiroh roles as real processes: witnesses that
// answer timestamp requests and cosign checkpoints, clients that ask for a
// witnessed lower bound on the time, and a Proof of History ticker pinned
// to those witnesses.
//
// Usage:
//
//	time-iroh witness   -key <file> [-interval 10s] [-service <name>] [-bind <addr>]
//	time-iroh now       -ticket <t> -witness <id,id,...> [-k 2] [-spread 5s] [-service <name>] [-bind <addr>]
//	time-iroh age       -witness <id,id,...> [-k 2] [-ticket <t>] <checkpoint file>
//	time-iroh tick      -key <file> -ticket <t> [-batch <n>] [-service <name>] [-bind <addr>]
//	time-iroh locate    -ticket <t> [-witness <id,id,...>] [-service <name>] [-bind <addr>] <index>
//	time-iroh calibrate [-n 1000000]
//
// A witness prints its endpoint id, its cosignature verifier key, and a
// ticket for the other roles to bootstrap from. Every role on a service
// joins the same gossip topic, derived from the service name, so -service
// must match across processes.
package main

import (
	"context"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/timeiroh"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const defaultService = "timeiroh.default"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	var err error
	switch os.Args[1] {
	case "witness":
		err = runWitness(ctx, os.Args[2:])
	case "now":
		err = runNow(ctx, os.Args[2:])
	case "age":
		err = runAge(ctx, os.Args[2:])
	case "tick":
		err = runTick(ctx, os.Args[2:])
	case "locate":
		err = runLocate(ctx, os.Args[2:])
	case "calibrate":
		err = runCalibrate(os.Args[2:])
	default:
		usage()
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "time-iroh:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage:
	time-iroh witness   -key <file> [-interval 10s] [-service <name>] [-bind <addr>]
	time-iroh now       -ticket <t> -witness <id,id,...> [-k 2] [-spread 5s] [-service <name>] [-bind <addr>]
	time-iroh age       -witness <id,id,...> [-k 2] [-ticket <t>] <checkpoint file>
	time-iroh tick      -key <file> -ticket <t> [-batch <n>] [-service <name>] [-bind <addr>]
	time-iroh locate    -ticket <t> [-witness <id,id,...>] [-service <name>] [-bind <addr>] <index>
	time-iroh calibrate [-n 1000000]
`)
	os.Exit(2)
}

// node is one iroh endpoint with gossip registered, joined to a service
// topic.
type node struct {
	ep     *iroh.Endpoint
	gossip *gossip.Gossip
	router *iroh.Router
	topic  *gossip.Topic
}

// join binds an endpoint, registers gossip, and subscribes to the service
// topic, bootstrapping from the peers named by ticket when it is not
// empty.
func join(ctx context.Context, bind, service, ticket string) (*node, error) {
	var opts []iroh.Option
	if bind != "" {
		addr, err := netip.ParseAddrPort(bind)
		if err != nil {
			return nil, fmt.Errorf("parse -bind: %w", err)
		}
		opts = append(opts, iroh.WithBindAddr(addr))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("bind endpoint: %w", err)
	}
	gg := gossip.NewGossip(ep)
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}, nil)
	if err != nil {
		_ = ep.Shutdown(ctx)
		return nil, fmt.Errorf("start router: %w", err)
	}
	var bootstrap []netaddr.EndpointAddr
	if ticket != "" {
		addr, err := endpointticket.Decode(ticket)
		if err != nil {
			return nil, fmt.Errorf("parse -ticket: %w", err)
		}
		bootstrap = append(bootstrap, addr)
	}
	topic, err := gg.Subscribe(ctx, timeiroh.TopicID(service), bootstrap)
	if err != nil {
		return nil, fmt.Errorf("subscribe to %q: %w", service, err)
	}
	return &node{ep: ep, gossip: gg, router: router, topic: topic}, nil
}

func (n *node) close() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = n.topic.Close()
	_ = n.router.Shutdown(ctx)
	n.gossip.Shutdown(ctx)
	_ = n.ep.Shutdown(ctx)
}

// ticket returns a ticket for this endpoint, waiting briefly for the
// endpoint to learn its dialable addresses.
func (n *node) ticket(ctx context.Context) string {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_ = n.ep.Online(ctx)
	return endpointticket.Encode(n.ep.Addr())
}

// loadKey reads a hex secret key from path, generating and writing one if
// the file does not exist.
func loadKey(path string) (key.SecretKey, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		sk, err := key.GenerateSecretKey()
		if err != nil {
			return key.SecretKey{}, fmt.Errorf("generate key: %w", err)
		}
		seed := sk.Bytes()
		if err := os.WriteFile(path, []byte(hex.EncodeToString(seed[:])+"\n"), 0o600); err != nil {
			return key.SecretKey{}, fmt.Errorf("write key: %w", err)
		}
		return sk, nil
	}
	if err != nil {
		return key.SecretKey{}, fmt.Errorf("read key: %w", err)
	}
	sk, err := key.ParseSecretKey(strings.TrimSpace(string(data)))
	if err != nil {
		return key.SecretKey{}, fmt.Errorf("parse key in %s: %w", path, err)
	}
	return sk, nil
}

// parseWitnesses parses a comma-separated list of witness endpoint ids.
func parseWitnesses(list string) ([]key.EndpointID, error) {
	if list == "" {
		return nil, errors.New("-witness is required")
	}
	var ids []key.EndpointID
	for field := range strings.SplitSeq(list, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		id, err := key.ParseEndpointID(field)
		if err != nil {
			return nil, fmt.Errorf("parse witness %q: %w", field, err)
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, errors.New("-witness lists no ids")
	}
	return ids, nil
}

func runWitness(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("witness", flag.ExitOnError)
	keyFile := fs.String("key", "", "secret key file, created if absent")
	interval := fs.Duration("interval", timeiroh.DefaultInterval, "unsolicited timestamp interval")
	service := fs.String("service", defaultService, "witness service name")
	bind := fs.String("bind", "", "local UDP address to bind")
	ticket := fs.String("ticket", "", "ticket of a peer to bootstrap from")
	fs.Parse(args)
	if *keyFile == "" {
		return errors.New("-key is required")
	}
	sk, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	n, err := join(ctx, *bind, *service, *ticket)
	if err != nil {
		return err
	}
	defer n.close()

	w := timeiroh.NewWitness(sk, nil)
	t := n.ticket(ctx)
	fmt.Printf("witness %s\n", w.ID())
	fmt.Printf("  service:    %s\n", *service)
	fmt.Printf("  ticket:     %s\n", t)
	fmt.Printf("  cosign key: %s\n", timeiroh.VerifierKey(w.ID()))
	fmt.Printf("  clients:    time-iroh now -ticket %s -witness %s -k 1 -service %s\n", t, w.ID(), *service)
	return w.Run(ctx, n.topic, *interval)
}

func runNow(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("now", flag.ExitOnError)
	ticket := fs.String("ticket", "", "ticket printed by a witness")
	witness := fs.String("witness", "", "comma-separated witness endpoint ids")
	k := fs.Int("k", 2, "witness timestamps required")
	spread := fs.Duration("spread", timeiroh.DefaultSpread, "widest disagreement accepted")
	service := fs.String("service", defaultService, "witness service name")
	bind := fs.String("bind", "", "local UDP address to bind")
	wait := fs.Duration("wait", 30*time.Second, "how long to wait for witnesses")
	fs.Parse(args)
	ids, err := parseWitnesses(*witness)
	if err != nil {
		return err
	}
	n, err := join(ctx, *bind, *service, *ticket)
	if err != nil {
		return err
	}
	defer n.close()
	if err := n.topic.Joined(ctx); err != nil {
		return fmt.Errorf("join topic: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	proof, err := timeiroh.NewClient(n.topic, ids, *k, *spread).Now(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("time is at least %s\n", proof.Lower.Format(time.RFC3339))
	for _, ts := range proof.Timestamps {
		fmt.Printf("  %s\n", ts)
	}
	return nil
}

func runAge(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("age", flag.ExitOnError)
	witness := fs.String("witness", "", "comma-separated witness endpoint ids")
	k := fs.Int("k", 2, "witness cosignatures required")
	ticket := fs.String("ticket", "", "ticket of a witness, to compare against witnessed time")
	service := fs.String("service", defaultService, "witness service name")
	bind := fs.String("bind", "", "local UDP address to bind")
	wait := fs.Duration("wait", 30*time.Second, "how long to wait for witnesses")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("age takes one checkpoint file")
	}
	ids, err := parseWitnesses(*witness)
	if err != nil {
		return err
	}
	msg, err := os.ReadFile(fs.Arg(0))
	if err != nil {
		return err
	}
	age, err := timeiroh.Age(msg, ids, *k)
	if err != nil {
		return err
	}
	fmt.Printf("age by the local clock: %v\n", age.Round(time.Second))
	if *ticket == "" {
		return nil
	}
	// With a ticket the age is also reported against a witnessed lower
	// bound on the time, for a host that does not trust its own clock.
	n, err := join(ctx, *bind, *service, *ticket)
	if err != nil {
		return err
	}
	defer n.close()
	if err := n.topic.Joined(ctx); err != nil {
		return fmt.Errorf("join topic: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	proof, err := timeiroh.NewClient(n.topic, ids, *k, timeiroh.DefaultSpread).Now(ctx)
	if err != nil {
		return err
	}
	cosignatures, err := timeiroh.Cosignatures(msg, ids)
	if err != nil {
		return err
	}
	newest := cosignatures[0].Time
	for _, c := range cosignatures {
		if c.Time.After(newest) {
			newest = c.Time
		}
	}
	fmt.Printf("age by witnessed time: at least %v\n", proof.Lower.Sub(newest).Round(time.Second))
	return nil
}

func runTick(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tick", flag.ExitOnError)
	keyFile := fs.String("key", "", "secret key file, created if absent")
	ticket := fs.String("ticket", "", "ticket printed by a witness")
	batch := fs.Uint64("batch", 0, "ticks between recorded entries; 0 calibrates for about ten entries a second")
	service := fs.String("service", defaultService, "witness service name")
	bind := fs.String("bind", "", "local UDP address to bind")
	fs.Parse(args)
	if *keyFile == "" {
		return errors.New("-key is required")
	}
	sk, err := loadKey(*keyFile)
	if err != nil {
		return err
	}
	n, err := join(ctx, *bind, *service, *ticket)
	if err != nil {
		return err
	}
	defer n.close()

	if *batch == 0 {
		// One recorded entry per batch, ten a second, keeps the chain
		// cheap to gossip on whatever machine this is.
		rate := timeiroh.Calibrate(1_000_000)
		*batch = max(uint64(rate/10), timeiroh.DefaultBatch)
		fmt.Printf("calibrated %.0f ticks/s, recording every %d ticks\n", rate, *batch)
	}
	genesis := sk.Public().Bytes()
	ticker := timeiroh.NewTicker(sk, genesis, *batch)
	fmt.Printf("ticker %s\n", ticker.ID())
	fmt.Printf("  service: %s\n", *service)
	fmt.Printf("  ticket:  %s\n", n.ticket(ctx))
	fmt.Printf("  genesis: %x\n", ticker.Genesis().Hash)

	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				index, hash := ticker.Head()
				fmt.Printf("tick %d %x\n", index, hash[:8])
			}
		}
	}()
	return ticker.Run(ctx, n.topic)
}

func runLocate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("locate", flag.ExitOnError)
	ticket := fs.String("ticket", "", "ticket printed by a witness or ticker")
	witness := fs.String("witness", "", "comma-separated witness endpoint ids")
	service := fs.String("service", defaultService, "witness service name")
	bind := fs.String("bind", "", "local UDP address to bind")
	wait := fs.Duration("wait", 60*time.Second, "how long to collect segments")
	fs.Parse(args)
	if fs.NArg() != 1 {
		return errors.New("locate takes one chain index")
	}
	var index uint64
	if _, err := fmt.Sscanf(fs.Arg(0), "%d", &index); err != nil {
		return fmt.Errorf("parse index %q: %w", fs.Arg(0), err)
	}
	ids, err := parseWitnesses(*witness)
	if err != nil {
		return err
	}
	n, err := join(ctx, *bind, *service, *ticket)
	if err != nil {
		return err
	}
	defer n.close()
	if err := n.topic.Joined(ctx); err != nil {
		return fmt.Errorf("join topic: %w", err)
	}

	ctx, cancel := context.WithTimeout(ctx, *wait)
	defer cancel()
	var chain []timeiroh.Entry
	for seg := range timeiroh.Segments(ctx, n.topic) {
		if len(chain) == 0 {
			// A client joining mid-stream has no genesis to anchor to:
			// it checks the ticker signature and rehashes what the
			// segment itself carries.
			if err := seg.VerifySignature(); err != nil {
				return err
			}
			if err := timeiroh.VerifyChain(seg.Entries); err != nil {
				return err
			}
		} else {
			prev := chain[len(chain)-1]
			if seg.From != prev.Index {
				continue // a gap: wait for a segment that continues the chain
			}
			if err := timeiroh.VerifySegment(prev, seg); err != nil {
				return fmt.Errorf("segment does not verify: %w", err)
			}
		}
		chain = append(chain, seg.Entries...)
		interval, err := timeiroh.Locate(chain, timeiroh.Pins(chain, ids), index)
		if err != nil {
			continue
		}
		fmt.Println(interval)
		return nil
	}
	if ctx.Err() != nil {
		return fmt.Errorf("no chain covering index %d arrived within %v", index, *wait)
	}
	return fmt.Errorf("topic closed before index %d was located", index)
}

func runCalibrate(args []string) error {
	fs := flag.NewFlagSet("calibrate", flag.ExitOnError)
	n := fs.Uint64("n", 1_000_000, "ticks to run")
	fs.Parse(args)
	rate := timeiroh.Calibrate(*n)
	fmt.Printf("%.0f ticks/s (%d ticks)\n", rate, *n)
	fmt.Printf("a chain of %d ticks is at least %v of sequential work on this machine\n",
		*n, (time.Duration(float64(*n) / rate * float64(time.Second))).Round(time.Millisecond))
	return nil
}
