// link-renegotiate reports direct-link candidates and demonstrates selection
// changes as a peer's advertised inventory changes.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
)

func main() {
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: link-renegotiate inspect|watch|simulate")
	}
	switch args[0] {
	case "inspect":
		return inspect(ctx, args[1:])
	case "watch":
		return watch(ctx, args[1:])
	case "simulate":
		return simulate(args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func inspect(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	inventory, err := directpath.Discover(ctx)
	if err != nil {
		return err
	}
	return writeJSON(os.Stdout, inventory)
}

func watch(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	remotePath := fs.String("remote", "", "peer inventory JSON file")
	interval := fs.Duration("interval", time.Second, "inventory refresh interval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *remotePath == "" {
		return errors.New("remote is required")
	}
	if *interval <= 0 {
		return errors.New("interval must be positive")
	}
	var renegotiator directpath.Renegotiator
	for {
		local, err := directpath.Discover(ctx)
		if err != nil {
			return err
		}
		remote, err := readInventory(*remotePath)
		if err != nil {
			return err
		}
		selection, changed := renegotiator.Reconcile(local, remote)
		if changed {
			if err := writeJSON(os.Stdout, selection); err != nil {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(*interval):
		}
	}
}

func simulate(args []string) error {
	fs := flag.NewFlagSet("simulate", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	available := func(kind directpath.LinkKind, iface, addr string) directpath.Link {
		return directpath.Link{Kind: kind, Interface: iface, Addresses: []string{addr}, State: directpath.Available}
	}
	steps := []struct {
		local  directpath.Inventory
		remote directpath.Inventory
	}{
		{
			local:  directpath.Inventory{Links: []directpath.Link{available(directpath.AWDL, "awdl0", "fe80::1/64")}},
			remote: directpath.Inventory{Links: []directpath.Link{available(directpath.AWDL, "awdl0", "fe80::2/64")}},
		},
		{
			local:  directpath.Inventory{Links: []directpath.Link{available(directpath.AWDL, "awdl0", "fe80::1/64"), available(directpath.Thunderbolt, "bridge0", "10.0.0.1/24")}},
			remote: directpath.Inventory{Links: []directpath.Link{available(directpath.AWDL, "awdl0", "fe80::2/64"), available(directpath.Thunderbolt, "bridge0", "10.0.0.2/24")}},
		},
		{
			local:  directpath.Inventory{Links: []directpath.Link{available(directpath.Thunderbolt, "bridge0", "10.0.0.1/24"), available(directpath.RDMA, "rdma0", "10.1.0.1/24")}},
			remote: directpath.Inventory{Links: []directpath.Link{available(directpath.Thunderbolt, "bridge0", "10.0.0.2/24"), available(directpath.RDMA, "rdma0", "10.1.0.2/24")}},
		},
	}
	var renegotiator directpath.Renegotiator
	for _, step := range steps {
		selection, changed := renegotiator.Reconcile(step.local, step.remote)
		if !changed {
			return errors.New("simulation did not renegotiate")
		}
		if err := writeJSON(os.Stdout, selection); err != nil {
			return err
		}
	}
	return nil
}

func readInventory(path string) (directpath.Inventory, error) {
	f, err := os.Open(path)
	if err != nil {
		return directpath.Inventory{}, fmt.Errorf("open remote inventory: %w", err)
	}
	defer f.Close()
	var inventory directpath.Inventory
	if err := json.NewDecoder(f).Decode(&inventory); err != nil {
		return directpath.Inventory{}, fmt.Errorf("decode remote inventory: %w", err)
	}
	return inventory, nil
}

func writeJSON(w *os.File, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}
