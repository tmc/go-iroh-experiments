package sumdbiroh

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
)

// Fetcher reads sumdb wire paths ("/latest", "/lookup/<mod>@<ver>",
// "/tile/8/...") from an upstream sumdb server or from a peer's manifest.
type Fetcher interface {
	Fetch(ctx context.Context, path string) ([]byte, error)
}

// HTTPFetcher fetches sumdb endpoints over HTTP from Base (for example,
// DefaultUpstream).
type HTTPFetcher struct {
	Base   string
	Client *http.Client
}

// Fetch retrieves path from Base. A 404 or 410 response returns ErrNotFound.
func (f HTTPFetcher) Fetch(ctx context.Context, path string) ([]byte, error) {
	if f.Base == "" {
		return nil, fmt.Errorf("%w: no upstream base URL", ErrNotFound)
	}
	base := strings.TrimRight(f.Base, "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return nil, fmt.Errorf("sumdbiroh: build request %s: %w", path, err)
	}
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sumdbiroh: fetch %s: %w", path, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("sumdbiroh: read %s: %w", path, err)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		return body, nil
	case http.StatusNotFound, http.StatusGone:
		return nil, fmt.Errorf("%w: %s (%d)", ErrNotFound, path, resp.StatusCode)
	default:
		return nil, fmt.Errorf("sumdbiroh: fetch %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
}

// ManifestFetcher returns a Fetcher that resolves tile paths through an
// opened peer manifest Index over iroh blobs.
func ManifestFetcher(ix *Index) Fetcher {
	return manifestFetcher{ix: ix}
}

type manifestFetcher struct {
	ix *Index
}

func (f manifestFetcher) Fetch(ctx context.Context, path string) ([]byte, error) {
	t, err := ParseTilePath(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrNotFound, path)
	}
	return f.ix.Tile(ctx, t)
}
