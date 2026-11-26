package goproxyiroh

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tmc/go-iroh/docs"
)

// newTestGateway returns a gateway backed by a lone node and the upstream
// proxy it falls back to.
func newTestGateway(t *testing.T, upstreamURL string) (*Gateway, *Node) {
	t.Helper()
	node := newTestNode(t)
	return &Gateway{
		Node:     node,
		Upstream: upstreamURL,
		Ticket:   func() docs.DocTicket { return node.Ticket(nil) },
		Logf:     t.Logf,
	}, node
}

// TestGatewayUpstream checks the fall-through: what the swarm does not
// hold, the gateway fetches upstream, publishes, and then serves from the
// swarm alone.
func TestGatewayUpstream(t *testing.T) {
	ctx := context.Background()
	files := newFixtureFiles(t)
	up := newUpstream(t, files)
	gateway, node := newTestGateway(t, up.URL)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	body, status := get(t, ctx, server, "/example.com/fixture/@v/v1.0.0.mod")
	if status != http.StatusOK || string(body) != string(files.Mod) {
		t.Fatalf("gateway .mod = %d, %q, want 200, %q", status, body, files.Mod)
	}
	// The whole version was published, not just the file that was asked
	// for, so the swarm holds a version as a unit.
	if _, ok := node.Bundle(fixture); !ok {
		t.Fatal("the fetched version was not published into the swarm")
	}
	before := len(up.requests())
	for _, path := range []string{
		"/example.com/fixture/@v/v1.0.0.info",
		"/example.com/fixture/@v/v1.0.0.zip",
		"/example.com/fixture/@latest",
	} {
		if _, status := get(t, ctx, server, path); status != http.StatusOK {
			t.Errorf("gateway %s = %d, want 200", path, status)
		}
	}
	if got := up.requests()[before:]; len(got) != 0 {
		t.Errorf("gateway asked upstream for %q after publishing the version", got)
	}
}

func TestGatewayStatus(t *testing.T) {
	ctx := context.Background()
	files := newFixtureFiles(t)
	up := newUpstream(t, files)
	up.serve("/sumdb/sum.golang.org/supported", nil)
	up.serve("/example.com/fixture/@v/master.info", []byte(`{"Version":"v1.0.0"}`))
	gateway, _ := newTestGateway(t, up.URL)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	tests := []struct {
		name string
		path string
		want int
	}{
		{"unknown module", "/example.com/unknown/@v/v1.0.0.info", http.StatusNotFound},
		{"unknown version", "/example.com/fixture/@v/v9.0.0.mod", http.StatusNotFound},
		{"unknown file", "/example.com/fixture/@v/v1.0.0.tar", http.StatusNotFound},
		{"not a proxy path", "/example.com/fixture", http.StatusNotFound},
		{"branch name resolves upstream", "/example.com/fixture/@v/master.info", http.StatusOK},
		{"sumdb passthrough", "/sumdb/sum.golang.org/supported", http.StatusOK},
		{"ticket", TicketPath, http.StatusOK},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, status := get(t, ctx, server, tt.path); status != tt.want {
				t.Errorf("GET %s = %d, want %d", tt.path, status, tt.want)
			}
		})
	}

	body, _ := get(t, ctx, server, TicketPath)
	if ticket := strings.TrimSpace(string(body)); ticket != gateway.Ticket().String() {
		t.Errorf("ticket = %q, want %q", ticket, gateway.Ticket().String())
	}

	req := httptest.NewRequest(http.MethodPost, "/example.com/fixture/@v/list", nil)
	w := httptest.NewRecorder()
	gateway.ServeHTTP(w, req)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want %d", w.Code, http.StatusMethodNotAllowed)
	}
}

// TestGatewayUpstreamFailure checks that a broken upstream is never
// reported as a missing module: the go command retries a 5xx and caches a
// 404.
func TestGatewayUpstreamFailure(t *testing.T) {
	ctx := context.Background()
	dead := newFailingUpstream(t)
	gateway, _ := newTestGateway(t, dead.URL)
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	if _, status := get(t, ctx, server, "/example.com/fixture/@v/v1.0.0.mod"); status != http.StatusBadGateway {
		t.Errorf("GET .mod with a failing upstream = %d, want %d", status, http.StatusBadGateway)
	}
	if _, status := get(t, ctx, server, "/example.com/fixture/@v/list"); status != http.StatusBadGateway {
		t.Errorf("GET list with a failing upstream = %d, want %d", status, http.StatusBadGateway)
	}
}

// TestGatewayOffline checks that a gateway with no upstream serves the
// swarm alone.
func TestGatewayOffline(t *testing.T) {
	ctx := context.Background()
	files := newFixtureFiles(t)
	gateway, node := newTestGateway(t, "")
	server := httptest.NewServer(gateway)
	t.Cleanup(server.Close)

	if _, status := get(t, ctx, server, "/example.com/fixture/@v/v1.0.0.mod"); status != http.StatusNotFound {
		t.Errorf("GET .mod offline and not in the swarm = %d, want 404", status)
	}
	if _, err := node.Publish(ctx, fixture, files); err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/example.com/fixture/@v/v1.0.0.mod": string(files.Mod),
		"/example.com/fixture/@v/list":       "v1.0.0\n",
		"/example.com/fixture/@latest":       string(files.Info),
	} {
		body, status := get(t, ctx, server, path)
		if status != http.StatusOK || string(body) != want {
			t.Errorf("GET %s offline = %d, %q, want 200, %q", path, status, body, want)
		}
	}
}
