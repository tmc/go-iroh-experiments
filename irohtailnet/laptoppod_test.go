package irohtailnet_test

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/tsnet"
)

const (
	podTag  = "tag:agentirc-pod"
	testKey = "tskey-auth-hermetic-test"
)

// member is one device's whole tailnet-only stack: transport, endpoint,
// admission with bindings, the ID endpoint and the directory.
type member struct {
	name string
	ts   *tsnet.Server
	tr   *irohtailnet.Transport
	ep   *iroh.Endpoint
	dir  *irohtailnet.Directory
}

func newMember(t *testing.T, ctx context.Context, name string, s *tsnet.Server, allow irohtailnet.Allowlist) *member {
	t.Helper()
	tr, err := irohtailnet.Listen(s, 0)
	if err != nil {
		t.Fatal(err)
	}
	lc, err := s.LocalClient()
	if err != nil {
		t.Fatal(err)
	}
	b, err := irohtailnet.OpenBindings(filepath.Join(t.TempDir(), "tailnet-bindings"))
	if err != nil {
		t.Fatal(err)
	}
	logf := func(f string, a ...any) { t.Logf(name+": "+f, a...) }
	admit := &irohtailnet.Admit{WhoIs: lc, Allow: allow, Bindings: b, Logf: logf}
	dir := &irohtailnet.Directory{Status: lc.Status, Client: s.HTTPClient(), Allow: allow, Logf: logf}
	lookup := &iroh.AddressLookupServices{}
	lookup.AddResolver(dir)
	opts := append(irohtailnet.Options(tr, admit), iroh.WithALPNs(alpn), iroh.WithAddressLookup(lookup))
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := s.Listen("tcp", ":7401")
	if err != nil {
		t.Fatal(err)
	}
	var hosts []string
	ip4, ip6 := s.TailscaleIPs()
	hosts = append(hosts, ip4.String(), ip6.String())
	if st, err := lc.Status(ctx); err == nil && st.Self != nil {
		hosts = append(hosts, st.Self.DNSName)
	}
	info := irohtailnet.IDInfo{ID: ep.ID().String(), UDP: tr.Addr().Port()}
	srv := &http.Server{Handler: irohtailnet.IDHandler(admit, hosts, info)}
	go srv.Serve(ln)
	t.Cleanup(func() {
		srv.Close()
		ep.Shutdown(context.Background())
		tr.Close()
	})
	go serveEcho(ctx, ep)
	return &member{name: name, ts: s, tr: tr, ep: ep, dir: dir}
}

func (m *member) lists(id key.EndpointID) bool {
	for _, p := range m.dir.Peers() {
		if p.ID == id {
			return true
		}
	}
	return false
}

func writeKeyFile(t *testing.T, key string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "authkey")
	if err := os.WriteFile(p, []byte(key+"\n"), 0o400); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestLaptopAndPod puts a laptop-like device (a person's login, untagged)
// and a pod-like one (an ephemeral device logged in with an auth key file,
// tagged tag:agentirc-pod) on one tailnet. They find each other through
// the tailnet alone and talk by endpoint ID. Mallory, on the tailnet but
// not allowed, is neither listed nor admitted, and an iroh endpoint off the
// tailnet reaches nobody.
func TestLaptopAndPod(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	n, err := newTestnetConfig(testnetConfig{AuthKey: testKey, Tags: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)

	sl, err := n.node(ctx, "laptop")
	if err != nil {
		t.Fatal(err)
	}
	sm, err := n.node(ctx, "mallory")
	if err != nil {
		t.Fatal(err)
	}
	sp, err := irohtailnet.StartPod(ctx, irohtailnet.PodConfig{
		Hostname:    "pod",
		AuthKeyFile: writeKeyFile(t, testKey),
		Tag:         podTag,
		Dir:         t.TempDir(),
		ControlURL:  n.controlURL,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sp.Close() })
	laptopLogin, err := login(ctx, sl)
	if err != nil {
		t.Fatal(err)
	}
	allow := irohtailnet.Allowlist{laptopLogin, podTag}

	laptop := newMember(t, ctx, "laptop", sl, allow)
	pod := newMember(t, ctx, "pod", sp, allow)
	// Mallory would answer the laptop and the pod if they asked.
	mallory := newMember(t, ctx, "mallory", sm, allow)

	for _, m := range []*member{laptop, pod} {
		checkTailnetOnly(t, m.ep)
	}

	t.Run("directory lists members only", func(t *testing.T) {
		for _, m := range []*member{laptop, pod} {
			if err := m.dir.Refresh(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if !laptop.lists(pod.ep.ID()) {
			t.Error("laptop's directory does not list the pod")
		}
		if !pod.lists(laptop.ep.ID()) {
			t.Error("pod's directory does not list the laptop")
		}
		for _, m := range []*member{laptop, pod} {
			if m.lists(mallory.ep.ID()) {
				t.Errorf("%s's directory lists mallory", m.name)
			}
		}
	})

	t.Run("members talk by endpoint ID", func(t *testing.T) {
		for _, c := range []struct{ from, to *member }{{laptop, pod}, {pod, laptop}} {
			got, err := echoOnce(ctx, c.from.ep, netaddr.NewEndpointAddr(c.to.ep.ID()), "hi from "+c.from.name)
			if err != nil {
				t.Fatalf("%s -> %s: %v", c.from.name, c.to.name, err)
			}
			if got != "hi from "+c.from.name {
				t.Fatalf("%s -> %s echo = %q", c.from.name, c.to.name, got)
			}
		}
	})

	t.Run("mallory is refused", func(t *testing.T) {
		resp, err := sm.HTTPClient().Get("http://" + netaddrString(sl) + ":7401" + irohtailnet.IDPath)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("mallory's ID request got %d, want 403", resp.StatusCode)
		}
		if got, err := echoOnce(ctx, mallory.ep, laptop.ep.Addr(), "let me in"); err == nil {
			t.Errorf("mallory got an echo from the laptop: %q", got)
		}
	})

	t.Run("off-tailnet endpoint reaches nobody", func(t *testing.T) {
		plain, err := iroh.Bind(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer plain.Shutdown(context.Background())
		dctx, dcancel := context.WithTimeout(ctx, 5*time.Second)
		defer dcancel()
		if c, err := plain.Connect(dctx, pod.ep.Addr(), alpn); err == nil {
			c.CloseWithError(0, "")
			t.Fatal("a plain iroh endpoint reached the pod")
		}
	})

	t.Run("laptop device is bound to its endpoint", func(t *testing.T) {
		// A second endpoint on the laptop's device, with a new key. The pod
		// bound that device to the first one above.
		other := newPeer(t, ctx, sl, allow)
		if got, err := echoOnce(ctx, other.ep, pod.ep.Addr(), "same device, new key"); err == nil {
			t.Fatalf("pod accepted a second endpoint ID from the laptop's device: %q", got)
		}
	})
}

// TestPodRefusesUntagged brings a pod up on a control server that applies
// no tags, as a user-owned key would: StartPod must shut it down.
func TestPodRefusesUntagged(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	n, err := newTestnetConfig(testnetConfig{AuthKey: testKey})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(n.Close)
	s, err := irohtailnet.StartPod(ctx, irohtailnet.PodConfig{
		Hostname:    "pod",
		AuthKeyFile: writeKeyFile(t, testKey),
		Tag:         podTag,
		Dir:         t.TempDir(),
		ControlURL:  n.controlURL,
	})
	if err == nil {
		s.Close()
		t.Fatal("StartPod accepted a device that came up untagged")
	}
	if !strings.Contains(err.Error(), "without "+podTag) {
		t.Fatalf("StartPod error = %v, want one about the missing tag", err)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("StartPod error contains the auth key")
	}
}

func netaddrString(s *tsnet.Server) string {
	ip4, _ := s.TailscaleIPs()
	return ip4.String()
}
