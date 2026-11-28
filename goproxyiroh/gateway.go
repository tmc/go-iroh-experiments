package goproxyiroh

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/module"
)

// DefaultUpstream is the proxy a gateway falls back to when the swarm
// cannot answer.
const DefaultUpstream = "https://proxy.golang.org"

// TicketPath is the path a gateway serves its swarm ticket on. It cannot
// collide with the GOPROXY protocol: a module path may not contain '@'.
const TicketPath = "/@ticket"

// A Gateway serves the GOPROXY protocol
// (https://go.dev/ref/mod#goproxy-protocol) from a swarm Node, falling back
// to an upstream proxy for what the swarm does not hold and publishing
// everything it fetches upstream into the swarm.
//
// A Gateway is trusted for availability only. Every zip and go.mod the go
// command downloads through it is verified against go.sum or the checksum
// database, exactly as with any other proxy, so a peer that serves the
// wrong bytes is caught by the go command, not by the gateway.
type Gateway struct {
	// Node is the swarm member the gateway serves from and publishes to.
	Node *Node

	// Upstream is the base URL of the proxy to fall back to, typically
	// DefaultUpstream. The empty string serves the swarm alone.
	Upstream string

	// Client fetches from Upstream. A nil Client uses http.DefaultClient.
	Client *http.Client

	// Topic, when non-nil, is the swarm gossip topic that newly published
	// versions are announced on, as held by Self.
	Topic *gossip.Topic
	Self  key.EndpointID

	// Ticket, when non-nil, returns the swarm ticket the gateway serves at
	// TicketPath.
	Ticket func() docs.DocTicket

	// Logf, when non-nil, logs swarm failures that fell through to the
	// upstream proxy. It is never used for protocol-level errors, which
	// the go command reports itself.
	Logf func(format string, args ...any)
}

// errOffline reports a gateway with no upstream proxy.
var errOffline = errors.New("goproxyiroh: no upstream proxy")

// ServeHTTP implements the GOPROXY protocol. Point GOPROXY at a gateway and
// an unmodified go command downloads modules from the swarm.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path == TicketPath {
		g.serveTicket(w, r)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, "/")
	if strings.HasPrefix(p, "sumdb/") {
		// The checksum database is passed through verbatim: serving it
		// from the swarm is a separate experiment.
		g.serveUpstream(w, r)
		return
	}
	if escaped, ok := strings.CutSuffix(p, "/@latest"); ok {
		path, err := module.UnescapePath(escaped)
		if err != nil {
			http.Error(w, "bad module path", http.StatusNotFound)
			return
		}
		g.serveLatest(w, r, path)
		return
	}
	escaped, file, ok := strings.Cut(p, "/@v/")
	if !ok || strings.Contains(file, "/") {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	path, err := module.UnescapePath(escaped)
	if err != nil {
		http.Error(w, "bad module path", http.StatusNotFound)
		return
	}
	if file == "list" {
		g.serveList(w, r, path)
		return
	}
	which, version, err := splitFile(file)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	g.serveFile(w, r, module.Version{Path: path, Version: version}, which)
}

// splitFile splits a version file name such as "v1.2.3.mod" into the file
// it names and the unescaped version.
func splitFile(file string) (File, string, error) {
	for _, which := range []File{Info, Mod, Zip} {
		escaped, ok := strings.CutSuffix(file, which.String())
		if !ok {
			continue
		}
		version, err := module.UnescapeVersion(escaped)
		if err != nil {
			return 0, "", fmt.Errorf("bad version %q", escaped)
		}
		return which, version, nil
	}
	return 0, "", fmt.Errorf("unknown file %q", file)
}

// serveFile answers a .info, .mod, or .zip request: from the swarm when it
// holds the version, otherwise from upstream, publishing what it fetched so
// the next gateway does not need upstream.
func (g *Gateway) serveFile(w http.ResponseWriter, r *http.Request, mv module.Version, which File) {
	ctx := r.Context()
	if !indexable(mv) {
		// A .info request may also carry a branch name or revision,
		// which only the upstream proxy can resolve and which is not
		// immutable, so it is never indexed.
		g.serveUpstream(w, r)
		return
	}
	if data, err := g.Node.File(ctx, mv, which); err == nil {
		serveBytes(w, which.contentType(), data)
		return
	} else if !errors.Is(err, ErrNotFound) {
		g.logf("swarm %s%s: %v", mv, which, err)
	}
	files, status, err := g.fetch(ctx, mv)
	if err != nil {
		g.fail(w, mv, err)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "not found", statusFor(status))
		return
	}
	g.publish(ctx, mv, files)
	serveBytes(w, which.contentType(), files.File(which))
}

// serveList answers a list request with the versions the swarm holds,
// merged with the upstream proxy's when the gateway has one. A gateway
// whose upstream is unreachable answers from the swarm alone.
func (g *Gateway) serveList(w http.ResponseWriter, r *http.Request, path string) {
	versions := g.Node.Versions(path)
	body, status, err := g.get(r.Context(), r.URL.EscapedPath())
	served := err == nil && status == http.StatusOK
	switch {
	case served:
		versions = append(versions, strings.Fields(string(body))...)
	case err != nil && !errors.Is(err, errOffline):
		g.logf("upstream list %s: %v", path, err)
	}
	if !served && len(versions) == 0 {
		if err == nil {
			http.Error(w, "not found", statusFor(status))
			return
		}
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	var b strings.Builder
	for _, v := range List(versions) {
		b.WriteString(v)
		b.WriteString("\n")
	}
	serveBytes(w, "text/plain; charset=UTF-8", []byte(b.String()))
}

// serveLatest answers a @latest request from the swarm's versions, falling
// back to upstream when the swarm knows none.
func (g *Gateway) serveLatest(w http.ResponseWriter, r *http.Request, path string) {
	ctx := r.Context()
	if version, ok := Latest(g.Node.Versions(path)); ok {
		mv := module.Version{Path: path, Version: version}
		data, err := g.Node.File(ctx, mv, Info)
		if err == nil {
			serveBytes(w, Info.contentType(), data)
			return
		}
		g.logf("swarm %s.info: %v", mv, err)
	}
	body, status, err := g.get(ctx, r.URL.EscapedPath())
	if err != nil {
		g.fail(w, module.Version{Path: path}, err)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "not found", statusFor(status))
		return
	}
	// Publish the version upstream resolved to, so the swarm holds it
	// even though the request never named it.
	var info struct{ Version string }
	if err := json.Unmarshal(body, &info); err == nil {
		mv := module.Version{Path: path, Version: info.Version}
		if indexable(mv) {
			if files, status, err := g.fetch(ctx, mv); err == nil && status == http.StatusOK {
				g.publish(ctx, mv, files)
			}
		}
	}
	serveBytes(w, Info.contentType(), body)
}

// serveTicket serves the swarm ticket, so that goproxy-iroh ticket can
// print the ticket of a running gateway. Passing ?readonly=1 (or true)
// strips any write capability and returns a read-only mirror ticket.
func (g *Gateway) serveTicket(w http.ResponseWriter, r *http.Request) {
	if g.Ticket == nil {
		http.Error(w, "no ticket", http.StatusNotFound)
		return
	}
	ticket := g.Ticket()
	if ro := r.URL.Query().Get("readonly"); ro == "1" || ro == "true" {
		ticket = docs.NewTicket(docs.NewReadCapability(ticket.Capability().NamespaceID()), ticket.Nodes())
	}
	serveBytes(w, "text/plain; charset=UTF-8", []byte(ticket.String()+"\n"))
}

// serveUpstream proxies one request verbatim to the upstream proxy.
func (g *Gateway) serveUpstream(w http.ResponseWriter, r *http.Request) {
	url := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		url += "?" + r.URL.RawQuery
	}
	body, status, err := g.get(r.Context(), url)
	if err != nil {
		g.fail(w, module.Version{}, err)
		return
	}
	if status != http.StatusOK {
		http.Error(w, "not found", statusFor(status))
		return
	}
	serveBytes(w, "application/octet-stream", body)
}

// fetch downloads the three files of mv from the gateway's upstream proxy.
func (g *Gateway) fetch(ctx context.Context, mv module.Version) (Files, int, error) {
	return fetchFiles(ctx, g.Client, g.Upstream, mv)
}

// Fetch downloads the three files of one module version from the proxy at
// upstream, using client or, when client is nil, http.DefaultClient. Any
// response other than 200 is an error: a version is published as a unit.
func Fetch(ctx context.Context, client *http.Client, upstream string, mv module.Version) (Files, error) {
	files, status, err := fetchFiles(ctx, client, upstream, mv)
	if err != nil {
		return Files{}, err
	}
	if status != http.StatusOK {
		return Files{}, fmt.Errorf("goproxyiroh: fetch %s: upstream status %d", mv, status)
	}
	return files, nil
}

// fetchFiles downloads the three files of mv. A status other than 200 is
// the upstream status of the first file that failed.
func fetchFiles(ctx context.Context, client *http.Client, upstream string, mv module.Version) (Files, int, error) {
	var files Files
	for _, which := range []File{Info, Mod, Zip} {
		path, err := upstreamPath(mv, which)
		if err != nil {
			return Files{}, 0, err
		}
		body, status, err := getUpstream(ctx, client, upstream, path)
		if err != nil {
			return Files{}, 0, err
		}
		if status != http.StatusOK {
			return Files{}, status, nil
		}
		switch which {
		case Info:
			files.Info = body
		case Mod:
			files.Mod = body
		case Zip:
			files.Zip = body
		}
	}
	return files, http.StatusOK, nil
}

// publish stores files in the swarm and announces the new version.
// Publishing is best effort: the request it came from is already answered.
// Read-only mirrors skip publishing silently.
func (g *Gateway) publish(ctx context.Context, mv module.Version, files Files) {
	if g.Node.ReadOnly() {
		return
	}
	hash, err := g.Node.Publish(ctx, mv, files)
	if err != nil {
		g.logf("publish %s: %v", mv, err)
		return
	}
	if g.Topic == nil {
		return
	}
	if err := Announce(ctx, g.Topic, g.Self, mv, hash); err != nil {
		g.logf("announce %s: %v", mv, err)
	}
}

// get fetches one path from the gateway's upstream proxy.
func (g *Gateway) get(ctx context.Context, path string) ([]byte, int, error) {
	return getUpstream(ctx, g.Client, g.Upstream, path)
}

// getUpstream fetches one path from the proxy at upstream. It reports an
// error only for a request that did not complete; an upstream 404 or 410 is
// a status, not an error.
func getUpstream(ctx context.Context, client *http.Client, upstream, path string) ([]byte, int, error) {
	if upstream == "" {
		return nil, 0, errOffline
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(upstream, "/")+path, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("goproxyiroh: upstream request: %w", err)
	}
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("goproxyiroh: upstream fetch: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, 0, fmt.Errorf("goproxyiroh: upstream body: %w", err)
	}
	return body, resp.StatusCode, nil
}

// fail reports a request the gateway could not complete. The go command
// retries a 5xx, so a transport failure must never look like a 404.
func (g *Gateway) fail(w http.ResponseWriter, mv module.Version, err error) {
	if errors.Is(err, errOffline) {
		http.Error(w, "not in swarm and gateway is offline", http.StatusNotFound)
		return
	}
	g.logf("upstream %s: %v", mv, err)
	http.Error(w, "upstream unavailable", http.StatusBadGateway)
}

func (g *Gateway) logf(format string, args ...any) {
	if g.Logf != nil {
		g.Logf(format, args...)
	}
}

// upstreamPath returns the GOPROXY path of one file of mv.
func upstreamPath(mv module.Version, which File) (string, error) {
	path, err := module.EscapePath(mv.Path)
	if err != nil {
		return "", fmt.Errorf("goproxyiroh: escape module path: %w", err)
	}
	version, err := module.EscapeVersion(mv.Version)
	if err != nil {
		return "", fmt.Errorf("goproxyiroh: escape version: %w", err)
	}
	return "/" + path + "/@v/" + version + which.String(), nil
}

// statusFor maps an upstream status onto the status the gateway reports.
// Only "not found" and "gone" are the module's own answers; anything else
// is a failure of the proxy, which the go command must not mistake for a
// missing version.
func statusFor(status int) int {
	if status == http.StatusNotFound || status == http.StatusGone {
		return status
	}
	return http.StatusBadGateway
}

// serveBytes writes a complete response body. The GOPROXY protocol has no
// partial content: a 200 always carries the whole file.
func serveBytes(w http.ResponseWriter, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}
