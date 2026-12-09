package tailnettest

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tailscale.com/tailcfg"
)

// HeadscaleEnv names the environment variable that enables
// [NewHeadscale]. Set it to 1 to run headscale in a container with the
// docker command, which must reach a Docker daemon (DOCKER_HOST or the
// current docker context).
const HeadscaleEnv = "TAILNETTEST_HEADSCALE"

// HeadscaleImage is the headscale image [NewHeadscale] runs unless the
// environment variable TAILNETTEST_HEADSCALE_IMAGE names another. 0.29
// is the first release that compiles grants with app capabilities.
const HeadscaleImage = "docker.io/headscale/headscale:0.29.8"

// tagOwner owns every tag; headscale takes only users and groups as
// owners. Tagged nodes join with tagged keys, owned by no user.
const tagOwner = "tagowner@tailnettest.example"

// headscale is the control of a Net run on a headscale container.
type headscale struct {
	t         testing.TB
	dir       string // mounted at /etc/headscale
	container string
	url       string

	mu   sync.Mutex
	tags []string // every tag a node has asked for, owned in the policy
	// grants as last set, kept so a policy rewritten for a new tag keeps
	// them.
	nodes  []*Node
	grants []Grant
}

// NewHeadscale returns a tailnet whose control server is headscale in a
// container, with policy compiled by headscale from a real policy file.
// It skips the test unless [HeadscaleEnv] is set. Logins are
// NAME@tailnettest.example, created in the throwaway server with keys
// that work nowhere else. Clients reach the server and an in-process
// DERP relay on 127.0.0.1; nothing leaves the machine but the image pull.
func NewHeadscale(t testing.TB) *Net {
	t.Helper()
	if os.Getenv(HeadscaleEnv) == "" {
		t.Skipf("tailnettest: set %s=1 to run headscale in a container", HeadscaleEnv)
	}
	n := &Net{t: t, dir: t.TempDir()}
	n.derpMap = infra(t, "127.0.0.1")
	// The directory must be visible to the Docker daemon; a VM such as
	// colima shares the home directory but not the system temp dir.
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(home, "tmp", "tailnettest")
	if err := os.MkdirAll(base, 0o755); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, "headscale-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	h := &headscale{t: t, dir: dir}
	if err := h.start(n.derpMap); err != nil {
		h.close()
		t.Fatalf("tailnettest: start headscale: %v", err)
	}
	t.Cleanup(h.close)
	n.ctl = h
	return n
}

func (h *headscale) start(derpMap *tailcfg.DERPMap) error {
	if err := os.MkdirAll(filepath.Join(h.dir, "lib"), 0o777); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(h.dir, "derp.yaml"), derpYAML(derpMap), 0o644); err != nil {
		return err
	}
	if err := h.writePolicy(); err != nil {
		return err
	}
	// The server URL must be the address clients use, which is known only
	// once Docker has picked a port: pick one first.
	port, err := freePort()
	if err != nil {
		return err
	}
	h.url = "http://127.0.0.1:" + strconv.Itoa(port)
	if err := os.WriteFile(filepath.Join(h.dir, "config.yaml"), []byte(headscaleConfig(h.url)), 0o644); err != nil {
		return err
	}
	var b [4]byte
	rand.Read(b[:])
	h.container = "tailnettest-headscale-" + hex.EncodeToString(b[:])
	image := HeadscaleImage
	if s := os.Getenv("TAILNETTEST_HEADSCALE_IMAGE"); s != "" {
		image = s
	}
	if _, err := docker("run", "-d", "--name", h.container,
		// Run as this user, so the files headscale writes can be removed.
		"--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
		"-p", fmt.Sprintf("127.0.0.1:%d:8080", port),
		"-v", h.dir+":/etc/headscale",
		"-v", filepath.Join(h.dir, "lib")+":/var/lib/headscale",
		image, "serve"); err != nil {
		h.container = ""
		return err
	}
	deadline := time.Now().Add(60 * time.Second)
	for {
		resp, err := http.Get(h.url + "/health")
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				if _, err := h.exec("users", "create", tagOwner); err != nil {
					return err
				}
				return h.reload()
			}
		}
		if time.Now().After(deadline) {
			logs, _ := docker("logs", "--tail", "30", h.container)
			return fmt.Errorf("headscale not healthy at %s: %v\n%s", h.url, err, logs)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

func (h *headscale) close() {
	if h.container != "" {
		if os.Getenv("TAILNETTEST_VERBOSE") != "" {
			logs, _ := docker("logs", "--tail", "50", h.container)
			h.t.Logf("headscale logs:\n%s", logs)
		}
		docker("rm", "-f", h.container)
		h.container = ""
	}
}

// join creates a user for an untagged node, or a tagged key for a tagged
// one, and returns a one-use preauth key. A tagged node takes its tags
// from the key; headscale refuses tags a node advertises itself unless
// its user owns them.
func (h *headscale) join(ctx context.Context, name string, tags []string) (string, string, bool, error) {
	args := []string{"preauthkeys", "create", "--expiration", "1h", "-o", "json"}
	if len(tags) > 0 {
		h.mu.Lock()
		changed := false
		for _, t := range tags {
			if !slices.Contains(h.tags, t) {
				h.tags = append(h.tags, t)
				changed = true
			}
		}
		h.mu.Unlock()
		if changed {
			if err := h.writePolicy(); err != nil {
				return "", "", false, err
			}
			if err := h.reload(); err != nil {
				return "", "", false, err
			}
		}
		args = append(args, "--tags", strings.Join(tags, ","))
	} else {
		out, err := h.exec("users", "create", name+"@tailnettest.example", "-o", "json")
		if err != nil {
			return "", "", false, err
		}
		var u struct {
			ID json.Number `json:"id"`
		}
		if err := json.Unmarshal(out, &u); err != nil {
			return "", "", false, fmt.Errorf("users create: %w: %s", err, out)
		}
		args = append(args, "--user", u.ID.String())
	}
	out, err := h.exec(args...)
	if err != nil {
		return "", "", false, err
	}
	var k struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(out, &k); err != nil || k.Key == "" {
		return "", "", false, fmt.Errorf("preauthkeys create: %v: %s", err, out)
	}
	return h.url, k.Key, false, nil
}

func (h *headscale) setGrants(_ context.Context, nodes []*Node, grants []Grant) error {
	h.mu.Lock()
	h.nodes, h.grants = nodes, grants
	h.mu.Unlock()
	if err := h.writePolicy(); err != nil {
		return err
	}
	return h.reload()
}

// writePolicy writes the policy file: every node may reach every other at
// the IP layer, every tag asked for is owned, and each grant gives its
// source an app capability toward its destination, both named by
// tailnet IP.
func (h *headscale) writePolicy() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	type grant struct {
		Src []string                                     `json:"src"`
		Dst []string                                     `json:"dst"`
		IP  []string                                     `json:"ip,omitempty"`
		App map[tailcfg.PeerCapability][]json.RawMessage `json:"app,omitempty"`
	}
	policy := struct {
		TagOwners map[string][]string `json:"tagOwners,omitempty"`
		Grants    []grant             `json:"grants"`
	}{TagOwners: map[string][]string{}}
	for _, t := range h.tags {
		policy.TagOwners[t] = []string{tagOwner}
	}
	policy.Grants = append(policy.Grants, grant{Src: []string{"*"}, Dst: []string{"*"}, IP: []string{"*"}})
	for _, g := range h.grants {
		var vs []json.RawMessage
		for _, v := range g.Values {
			vs = append(vs, json.RawMessage(v))
		}
		src := g.SrcTag
		if src == "" {
			src = g.Src.IP.String()
		}
		policy.Grants = append(policy.Grants, grant{
			Src: []string{src},
			Dst: []string{g.Dst.IP.String()},
			App: map[tailcfg.PeerCapability][]json.RawMessage{g.Cap: vs},
		})
	}
	b, err := json.MarshalIndent(policy, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(h.dir, "policy.hujson"), b, 0o644)
}

// reload applies the policy file with headscale policy set, which
// compiles it and fails if headscale rejects it.
func (h *headscale) reload() error {
	_, err := h.exec("policy", "set", "--file", "/etc/headscale/policy.hujson")
	return err
}

func (h *headscale) exec(args ...string) ([]byte, error) {
	return docker(append([]string{"exec", h.container, "headscale"}, args...)...)
}

func docker(args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.Command("docker", args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return stdout.Bytes(), fmt.Errorf("docker %s: %v: %s", strings.Join(args, " "), err, bytes.TrimSpace(stderr.Bytes()))
	}
	return stdout.Bytes(), nil
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}

// derpYAML returns m as the YAML headscale's derp.paths file takes: it
// decodes tailcfg.DERPMap with gopkg.in/yaml.v3, whose keys are the
// lowercased Go field names, and whose region IDs must be integers, which
// JSON cannot write as keys.
func derpYAML(m *tailcfg.DERPMap) []byte {
	var b strings.Builder
	b.WriteString("regions:\n")
	for id, r := range m.Regions {
		fmt.Fprintf(&b, "  %d:\n    regionid: %d\n    regioncode: %q\n    regionname: %q\n    nodes:\n", id, r.RegionID, r.RegionCode, r.RegionCode)
		for _, n := range r.Nodes {
			fmt.Fprintf(&b, "      - name: %q\n        regionid: %d\n        hostname: %q\n        ipv4: %q\n        ipv6: %q\n        stunport: %d\n        derpport: %d\n        insecurefortests: %v\n        stuntestip: %q\n",
				n.Name, n.RegionID, n.HostName, n.IPv4, n.IPv6, n.STUNPort, n.DERPPort, n.InsecureForTests, n.STUNTestIP)
		}
	}
	return []byte(b.String())
}

func headscaleConfig(serverURL string) string {
	return `server_url: ` + serverURL + `
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: false
  urls: []
  paths:
    - /etc/headscale/derp.yaml
  auto_update_enabled: false
disable_check_updates: true
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: false
  base_domain: tailnettest.example
  override_local_dns: false
policy:
  mode: database
unix_socket: /var/lib/headscale/headscale.sock
unix_socket_permission: "0770"
log:
  level: info
logtail:
  enabled: false
`
}
