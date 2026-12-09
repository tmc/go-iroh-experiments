// Irohtspolicy prints what the tailnet policy lets one peer do to this
// device under an irohtspolicy capability.
//
// Usage:
//
//	irohtspolicy check -cap example.com/cap/iroh -as 100.101.102.103 [-alpn A [-op OP] [-topic T]]
//
// It runs WhoIs for the -as address against the local tailscaled, prints
// the peer's identity and each value of the capability it holds toward
// this device, with the reason for each value it skips, and, with -alpn,
// whether that request is allowed. It is read-only. Run it on the
// destination device: grants are evaluated there.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "check" {
		fmt.Fprintln(os.Stderr, "usage: irohtspolicy check -cap NAME -as IP [-alpn A [-op OP] [-topic T]]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	capName := fs.String("cap", "", "capability `name`, such as example.com/cap/iroh")
	as := fs.String("as", "", "tailnet `address` of the peer to check")
	var r irohtspolicy.Request
	fs.StringVar(&r.ALPN, "alpn", "", "`ALPN` to decide on")
	fs.StringVar(&r.Op, "op", "", "`op` to decide on, with -alpn")
	fs.StringVar(&r.Topic, "topic", "", "`topic` to decide on, with -alpn")
	fs.Parse(os.Args[2:])
	if *capName == "" || *as == "" {
		fs.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok, err := check(ctx, os.Stdout, new(local.Client), tailcfg.PeerCapability(*capName), *as, r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "irohtspolicy:", err)
		os.Exit(1)
	}
	if r.ALPN != "" && !ok {
		os.Exit(3)
	}
}

// check writes the decision table for the peer at addr to w and reports
// whether r, if it names an ALPN, is allowed.
func check(ctx context.Context, w io.Writer, who irohtailnet.WhoIser, name tailcfg.PeerCapability, addr string, r irohtspolicy.Request) (bool, error) {
	resp, err := who.WhoIs(ctx, addr)
	if err != nil {
		return false, fmt.Errorf("whois %s: %w", addr, err)
	}
	id, err := irohtailnet.IdentityOf(resp)
	if err != nil {
		return false, err
	}
	fmt.Fprintf(w, "peer\t%s\n", addr)
	if id.Login != "" {
		fmt.Fprintf(w, "login\t%s\n", id.Login)
	} else {
		fmt.Fprintf(w, "tags\t%v\n", id.Tags)
	}
	fmt.Fprintf(w, "device\t%s (%s)\n", id.Node, id.StableID)
	if id.Shared {
		fmt.Fprintln(w, "shared\tyes: refused unless its login is on the local list")
	}
	g, errs := irohtspolicy.Parse(resp.CapMap, name)
	fmt.Fprintf(w, "grant\t%v\n", g)
	for _, err := range errs {
		fmt.Fprintf(w, "skipped\t%v\n", err)
	}
	if r.ALPN == "" {
		return false, nil
	}
	ok := g.Allows(r) && !id.Shared
	verdict := "deny"
	if ok {
		verdict = "allow"
	}
	fmt.Fprintf(w, "request\talpn=%q op=%q topic=%q: %s\n", r.ALPN, r.Op, r.Topic, verdict)
	return ok, nil
}
