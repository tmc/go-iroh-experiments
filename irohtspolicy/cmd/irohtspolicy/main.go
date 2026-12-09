// Irohtspolicy prints what the tailnet policy lets one peer do to this
// device under an irohtspolicy capability.
//
// Usage:
//
//	irohtspolicy check -cap example.com/cap/iroh -as 100.101.102.103 [lists] [-alpn A [-op OP] [-topic T]]
//	irohtspolicy check -trust trust.hujson -as 100.101.102.103 [-alpn A [-op OP] [-topic T]]
//
// It runs WhoIs for the -as address against the local tailscaled, prints
// the peer's identity and each value of the capability it holds toward
// this device, with the reason for each value it skips, and, with -alpn,
// whether that request is allowed. It is read-only. Run it on the
// destination device: grants are evaluated there.
//
// The decision is the one an irohtspolicy.Policy with the same lists
// makes. Each list is comma-separated:
//
//	-allow L      what agentirc's -allow means with a policy: -require L -shared-in L
//	-require L    logins and tag:NAME entries every peer must match
//	-shared-in L  logins of shared-in devices that may be admitted
//	-deny L       logins, tag:NAME and endpoint:ID entries that are refused
//
// With -trust, the authorities and deny list come from a trust file
// instead (see irohtspolicy.ParseTrust), and check prints each
// authority's answer. It refuses a file ParseTrust refuses, such as one
// that requires a remote authority for every request.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh-experiments/irohtspolicy"
	"tailscale.com/client/local"
	"tailscale.com/tailcfg"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "check" {
		fmt.Fprintln(os.Stderr, "usage: irohtspolicy check {-cap NAME [-allow L | -require L -shared-in L] [-deny L] | -trust FILE} -as IP [-alpn A [-op OP] [-topic T]]")
		os.Exit(2)
	}
	fs := flag.NewFlagSet("check", flag.ExitOnError)
	var c config
	fs.StringVar(&c.cap, "cap", "", "capability `name`, such as example.com/cap/iroh")
	as := fs.String("as", "", "tailnet `address` of the peer to check")
	fs.StringVar(&c.allow, "allow", "", "comma-separated `list`: what agentirc's -allow means with a policy")
	fs.StringVar(&c.require, "require", "", "comma-separated `list` every peer must match")
	fs.StringVar(&c.sharedIn, "shared-in", "", "comma-separated `logins` of shared-in devices that may be admitted")
	fs.StringVar(&c.deny, "deny", "", "comma-separated `list` of logins, tag:NAME and endpoint:ID entries to refuse")
	trust := fs.String("trust", "", "trust `file` naming the authorities, in place of -cap and the lists")
	var r irohtspolicy.Request
	fs.StringVar(&r.ALPN, "alpn", "", "`ALPN` to decide on")
	fs.StringVar(&r.Op, "op", "", "`op` to decide on, with -alpn")
	fs.StringVar(&r.Topic, "topic", "", "`topic` to decide on, with -alpn")
	fs.Parse(os.Args[2:])
	if *trust != "" {
		b, err := os.ReadFile(*trust)
		if err != nil {
			fmt.Fprintln(os.Stderr, "irohtspolicy:", err)
			os.Exit(1)
		}
		c.trust = b
	}
	if (c.cap == "") == (c.trust == nil) || *as == "" {
		fs.Usage()
		os.Exit(2)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok, err := check(ctx, os.Stdout, new(local.Client), c, *as, r)
	if err != nil {
		fmt.Fprintln(os.Stderr, "irohtspolicy:", err)
		os.Exit(1)
	}
	if r.ALPN != "" && !ok {
		os.Exit(3)
	}
}

// A config is the flags that build the Policy check evaluates.
type config struct {
	cap      string
	allow    string
	require  string
	sharedIn string
	deny     string
	trust    []byte // a trust file, in place of the others
}

// policy returns the Policy c describes, looking peers up with who.
func (c config) policy(who irohtailnet.WhoIser) (*irohtspolicy.Policy, error) {
	if c.trust != nil {
		if c.cap != "" || c.allow != "" || c.require != "" || c.sharedIn != "" || c.deny != "" {
			return nil, fmt.Errorf("-trust names every authority; give it alone")
		}
		t, err := irohtspolicy.ParseTrust(c.trust, irohtspolicy.TrustEnv{WhoIs: who})
		if err != nil {
			return nil, err
		}
		return &irohtspolicy.Policy{Authorities: t.Authorities, Deny: t.Deny}, nil
	}
	p := &irohtspolicy.Policy{WhoIs: who, Cap: tailcfg.PeerCapability(c.cap)}
	if c.allow != "" {
		if c.require != "" || c.sharedIn != "" {
			return nil, fmt.Errorf("-allow sets -require and -shared-in; give one or the others")
		}
		l := list(c.allow)
		if err := l.Validate(); err != nil {
			return nil, fmt.Errorf("-allow: %w", err)
		}
		p.SetAllowlist(l)
	}
	if c.require != "" {
		p.Require = list(c.require)
		if err := p.Require.Validate(); err != nil {
			return nil, fmt.Errorf("-require: %w", err)
		}
	}
	if c.sharedIn != "" {
		p.SharedIn = list(c.sharedIn)
		if err := p.SharedIn.Validate(); err != nil {
			return nil, fmt.Errorf("-shared-in: %w", err)
		}
	}
	if c.deny != "" {
		p.Deny = list(c.deny)
	}
	return p, nil
}

func list(s string) irohtailnet.Allowlist {
	var l irohtailnet.Allowlist
	for _, e := range strings.Split(s, ",") {
		if e = strings.TrimSpace(e); e != "" {
			l = append(l, e)
		}
	}
	return l
}

// check writes the decision table for the peer at addr to w and reports
// whether r, if it names an ALPN, is allowed. The decision is the Policy
// c describes: check prints what WhoIs says, and the Policy decides.
func check(ctx context.Context, w io.Writer, who irohtailnet.WhoIser, c config, addr string, r irohtspolicy.Request) (bool, error) {
	p, err := c.policy(who)
	if err != nil {
		return false, err
	}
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
		fmt.Fprintln(w, "shared\tyes: refused unless its login is on the shared-in list")
	}
	caps := []tailcfg.PeerCapability{p.Cap}
	if p.Cap == "" {
		caps = nil
		for _, t := range p.Authorities {
			if tn, ok := t.Authority.(*irohtspolicy.Tailnet); ok {
				caps = append(caps, tn.Cap)
			}
		}
	}
	for _, name := range caps {
		g, errs := irohtspolicy.Parse(resp.CapMap, name)
		fmt.Fprintf(w, "grant\t%s: %v\n", name, g)
		for _, err := range errs {
			fmt.Fprintf(w, "skipped\t%v\n", err)
		}
	}
	if r.ALPN == "" {
		return false, nil
	}
	e, err := p.Explain(ctx, addr, r)
	if err != nil {
		return false, err
	}
	for _, a := range e.Answers {
		scope := "out of scope"
		if a.InScope {
			scope = "in scope"
		}
		detail := a.Verdict.Principal
		switch {
		case a.Err != nil:
			detail = a.Err.Error()
		case a.Verdict.Reason != "":
			detail = a.Verdict.Reason
		}
		fmt.Fprintf(w, "%s\t%s, %s %v: %s %s\n", a.Authority, a.Mode, scope, a.Scope, a.Status, detail)
	}
	verdict := "allow"
	if !e.Allowed {
		verdict = "deny: " + e.Reason
	}
	fmt.Fprintf(w, "request\talpn=%q op=%q topic=%q: %s\n", r.ALPN, r.Op, r.Topic, verdict)
	return e.Allowed, nil
}
