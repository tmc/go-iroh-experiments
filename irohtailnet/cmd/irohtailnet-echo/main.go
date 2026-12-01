// Command irohtailnet-echo runs an iroh echo that works only over a
// Tailscale tailnet.
//
// Each run is its own tailnet device, through tsnet; the machine does not
// need Tailscale installed. The first run of each prints a login URL to
// stderr: open it to add the device to your tailnet. The device's node key
// is kept in the state directory, so treat that directory like a key.
//
//	irohtailnet-echo listen -allow LOGIN|tag:NAME[,...] [-port 7447] [-hostname irohtailnet-echo] [-state DIR]
//	irohtailnet-echo dial -allow LOGIN|tag:NAME[,...] -id ENDPOINT-ID -peer TAILNET-IP:PORT [-hostname irohtailnet-dial] [-state DIR] [MESSAGE]
//
// listen prints the dial command a peer needs. Both sides check the other
// against -allow: a login such as alice@example.com, or a device tag such as
// tag:server. Nothing is allowed by default.
//
// The command refuses to start when TS_AUTHKEY, TS_AUTH_KEY or
// TS_CLIENT_SECRET is set; it never takes an auth key.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tsnet"
)

const alpn = "irohtailnet/echo/1"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "irohtailnet-echo:", err)
		os.Exit(1)
	}
}

type config struct {
	allow    irohtailnet.Allowlist
	hostname string
	state    string
	port     uint
	id       string
	peer     string
	message  string
}

func parse(args []string, stderr io.Writer) (cmd string, c config, err error) {
	if len(args) == 0 || (args[0] != "listen" && args[0] != "dial") {
		return "", c, errors.New("usage: irohtailnet-echo listen|dial [flags]")
	}
	cmd = args[0]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	allow := fs.String("allow", "", "comma-separated logins and tag:NAME entries to let in")
	fs.StringVar(&c.hostname, "hostname", "irohtailnet-"+map[string]string{"listen": "echo", "dial": "dial"}[cmd], "tailnet device name")
	fs.StringVar(&c.state, "state", "", "state directory (default: user config dir)")
	if cmd == "listen" {
		fs.UintVar(&c.port, "port", 7447, "tailnet UDP port")
	} else {
		fs.StringVar(&c.id, "id", "", "the listener's endpoint ID")
		fs.StringVar(&c.peer, "peer", "", "the listener's tailnet ip:port")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return "", c, err
	}
	for _, e := range strings.Split(*allow, ",") {
		if e = strings.TrimSpace(e); e != "" {
			c.allow = append(c.allow, e)
		}
	}
	if len(c.allow) == 0 {
		return "", c, errors.New("-allow is empty; nothing would be let in")
	}
	if c.port > 65535 {
		return "", c, fmt.Errorf("-port %d out of range", c.port)
	}
	if cmd == "dial" {
		if c.id == "" || c.peer == "" {
			return "", c, errors.New("dial needs -id and -peer")
		}
		c.message = strings.Join(fs.Args(), " ")
		if c.message == "" {
			c.message = "hello over the tailnet"
		}
	}
	return cmd, c, nil
}

// checkEnv refuses to run with an auth key in the environment, which tsnet
// would otherwise use without asking.
func checkEnv(getenv func(string) string) error {
	for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET"} {
		if getenv(k) != "" {
			return fmt.Errorf("%s is set; this command never takes an auth key, unset it and log in through the URL", k)
		}
	}
	return nil
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	cmd, c, err := parse(args, stderr)
	if err != nil {
		return err
	}
	if err := checkEnv(os.Getenv); err != nil {
		return err
	}
	if c.state == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return err
		}
		c.state = filepath.Join(dir, "irohtailnet-echo", c.hostname)
	}
	if err := os.MkdirAll(c.state, 0o700); err != nil {
		return err
	}
	s := &tsnet.Server{
		Dir:      c.state,
		Hostname: c.hostname,
		Logf:     func(string, ...any) {},
		UserLogf: log.New(stderr, "", 0).Printf,
	}
	defer s.Close()
	if _, err := s.Up(ctx); err != nil {
		return fmt.Errorf("join tailnet: %w", err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		return err
	}
	tr, err := irohtailnet.Listen(s, uint16(c.port))
	if err != nil {
		return err
	}
	defer tr.Close()
	admit := &irohtailnet.Admit{WhoIs: lc, Allow: c.allow, Logf: log.New(stderr, "", 0).Printf}
	opts := irohtailnet.Options(tr, admit)
	if cmd == "listen" {
		opts = append(opts, iroh.WithALPNs(alpn))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return err
	}
	defer ep.Shutdown(context.Background())

	if cmd == "listen" {
		fmt.Fprintf(stdout, "listening on the tailnet at %v\n", tr.Addr())
		fmt.Fprintf(stdout, "dial with: irohtailnet-echo dial -allow LOGIN -id %s -peer %v\n", ep.ID(), tr.Addr())
		return serve(ctx, ep)
	}
	id, err := key.ParseEndpointID(c.id)
	if err != nil {
		return fmt.Errorf("-id: %w", err)
	}
	peer, err := netip.ParseAddrPort(c.peer)
	if err != nil {
		return fmt.Errorf("-peer: %w", err)
	}
	if !irohtailnet.IsTailnetAddr(peer.Addr()) {
		return fmt.Errorf("-peer %v is not a tailnet address", peer)
	}
	reply, err := echo(ctx, ep, netaddr.NewEndpointAddr(id, irohtailnet.Encode(peer)), c.message)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, reply)
	return nil
}

func serve(ctx context.Context, ep *iroh.Endpoint) error {
	for {
		conn, err := ep.Accept(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go func() {
			defer conn.CloseWithError(0, "")
			s, err := conn.AcceptStream(ctx)
			if err != nil {
				return
			}
			b, _ := io.ReadAll(io.LimitReader(s, 64<<10))
			s.Write(b)
			s.Close()
		}()
	}
}

func echo(ctx context.Context, ep *iroh.Endpoint, to netaddr.EndpointAddr, msg string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := ep.Connect(ctx, to, alpn)
	if err != nil {
		return "", fmt.Errorf("connect: %w", err)
	}
	defer conn.CloseWithError(0, "")
	s, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return "", err
	}
	if _, err := s.Write([]byte(msg)); err != nil {
		return "", err
	}
	if err := s.CloseWrite(); err != nil {
		return "", err
	}
	b, err := io.ReadAll(s)
	return string(b), err
}
