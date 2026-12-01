// K8speers runs one member of a k8speers group and prints the membership each
// time it changes.
//
// Usage:
//
//	k8speers -topic workers -seed-host peers-0.peers -seed-id ID [-key-file FILE] [-listen [::]:7400]
//	k8speers keygen -out FILE
//
// A member whose key file holds the seed's key is the seed. Others may omit
// -key-file and get a fresh identity each start. keygen writes a new secret
// key to FILE (mode 0600) and prints its endpoint ID, for the seed's Secret
// and ConfigMap.
//
// Each change prints one line:
//
//	members 3 4a1b..., 9f0c..., e211...
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/tmc/go-iroh-experiments/k8speers"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "k8speers:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) > 0 && args[0] == "keygen" {
		return keygen(args[1:])
	}
	fs := flag.NewFlagSet("k8speers", flag.ContinueOnError)
	topic := fs.String("topic", "", "membership topic")
	seedHost := fs.String("seed-host", "", "DNS name of the seed pod")
	seedPort := fs.Uint("seed-port", 7400, "seed's iroh UDP port")
	seedID := fs.String("seed-id", "", "seed's endpoint ID")
	keyFile := fs.String("key-file", "", "secret key file (required for the seed)")
	listen := fs.String("listen", "[::]:7400", "iroh UDP bind address")
	interval := fs.Duration("interval", k8speers.DefaultInterval, "announce interval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	id, err := key.ParseEndpointID(*seedID)
	if err != nil {
		return fmt.Errorf("-seed-id: %w", err)
	}
	bind, err := netip.ParseAddrPort(*listen)
	if err != nil {
		return fmt.Errorf("-listen: %w", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	lookup := &iroh.AddressLookupServices{}
	opts := []iroh.Option{
		iroh.WithBindAddr(bind),
		iroh.WithAddressLookup(lookup),
		iroh.WithTransportConfig(k8speers.TransportConfig(*interval)),
	}
	if *keyFile != "" {
		sk, err := k8speers.ReadKeyFile(*keyFile)
		if err != nil {
			return err
		}
		opts = append(opts, iroh.WithSecretKey(sk))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return fmt.Errorf("bind: %w", err)
	}
	defer ep.Shutdown(context.Background())
	g := gossip.NewGossip(ep)
	defer g.Shutdown(context.Background())
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: g.Handler()}, nil)
	if err != nil {
		return fmt.Errorf("router: %w", err)
	}
	defer router.Shutdown(context.Background())

	m, err := k8speers.Join(ctx, ep, k8speers.Config{
		Topic:    *topic,
		Seed:     k8speers.Seed{Host: *seedHost, Port: uint16(*seedPort), ID: id},
		Gossip:   g,
		Lookup:   lookup,
		Interval: *interval,
	})
	if err != nil {
		return err
	}
	defer m.Close()
	fmt.Printf("endpoint %s seed=%v\n", ep.ID(), ep.ID() == id)
	for snap := range m.Watch(ctx) {
		ids := make([]string, len(snap))
		for i, mem := range snap {
			ids[i] = mem.ID.String()
		}
		fmt.Printf("%s members %d %s\n", time.Now().UTC().Format(time.RFC3339), len(snap), strings.Join(ids, ", "))
	}
	return nil
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", "", "file to write the secret key to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("keygen: -out is required")
	}
	sk, err := key.GenerateSecretKey()
	if err != nil {
		return err
	}
	seed := sk.Bytes()
	f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keygen: %w", err)
	}
	if _, err := fmt.Fprintf(f, "%x\n", seed[:]); err != nil {
		f.Close()
		return fmt.Errorf("keygen: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("keygen: %w", err)
	}
	fmt.Println(sk.Public().EndpointID())
	return nil
}
