package sigstoreiroh

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// SearchPath is the prefix of the gateway's search extension, which the
// tlog-tiles read API does not define: GET /search/<hex sha256> answers
// with a JSON [SearchResult].
const SearchPath = "/search/"

// A Gateway serves the tlog-tiles read API from a [Mirror]: "/checkpoint",
// "/tile/<L>/<N>[.p/<W>]", and "/tile/entries/<N>[.p/<W>]", plus the
// "/search/<sha256>" extension. The checkpoint is served as the mirror
// accepted it, witness cosignatures intact, so a reader configured with a
// trusted root pointing at the gateway verifies unchanged.
//
// A Gateway is trusted for availability only: every tile it serves is
// byte-identical to the origin's, and a reader checks it against the
// checkpoint as it would any other source.
type Gateway struct {
	// Mirror answers the requests.
	Mirror *Mirror

	// Logf, when non-nil, logs requests the mirror could not answer.
	Logf func(format string, args ...any)
}

// ServeHTTP implements [http.Handler].
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch {
	case r.URL.Path == "/checkpoint":
		g.serveCheckpoint(w, r)
	case strings.HasPrefix(r.URL.Path, "/tile/"):
		g.serveTile(w, r)
	case strings.HasPrefix(r.URL.Path, SearchPath):
		g.serveSearch(w, r)
	default:
		http.Error(w, "not found", http.StatusNotFound)
	}
}

// serveCheckpoint serves the mirror's accepted checkpoint note.
func (g *Gateway) serveCheckpoint(w http.ResponseWriter, r *http.Request) {
	_, msg, err := g.Mirror.Head()
	if err != nil {
		g.fail(w, r, err)
		return
	}
	// The checkpoint is mutable, so it must not be cached beyond a few
	// seconds; the tlog-tiles spec says so and readers rely on it.
	w.Header().Set("Cache-Control", "no-store")
	serve(w, "text/plain; charset=utf-8", msg)
}

// serveTile serves one hash tile or entry bundle.
func (g *Gateway) serveTile(w http.ResponseWriter, r *http.Request) {
	t, err := ParseTilePath(r.URL.Path)
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	ix, err := g.Mirror.Index(r.Context())
	if err != nil {
		g.fail(w, r, err)
		return
	}
	data, err := ix.Tile(r.Context(), t)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	serve(w, "application/octet-stream", data)
}

// searchResponse is the JSON form of a search answer. It names the
// manifest a negative answer was read under, so the answer can be held
// against the manifest every other mirror announces for the same tree.
type searchResponse struct {
	Key      string      `json:"key"`
	Size     int64       `json:"size"`
	Manifest string      `json:"manifest"`
	Entries  []searchHit `json:"entries"`
}

type searchHit struct {
	Index int64           `json:"index"`
	Entry json.RawMessage `json:"entry"`
}

// serveSearch answers the search extension for a hex-encoded SHA-256
// artifact digest.
func (g *Gateway) serveSearch(w http.ResponseWriter, r *http.Request) {
	digest, err := hex.DecodeString(strings.TrimPrefix(r.URL.Path, SearchPath))
	if err != nil || len(digest) != 32 {
		http.Error(w, "search takes a hex sha256 digest", http.StatusBadRequest)
		return
	}
	key := DigestKey(digest)
	result, err := g.Mirror.Search(r.Context(), key)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	resp := searchResponse{
		Key:      hex.EncodeToString(key[:]),
		Size:     result.Size,
		Manifest: result.Manifest.String(),
		Entries:  []searchHit{},
	}
	for _, hit := range result.Hits {
		entry := json.RawMessage(hit.Entry)
		if !json.Valid(entry) {
			entry, _ = json.Marshal(string(hit.Entry))
		}
		resp.Entries = append(resp.Entries, searchHit{Index: hit.Index, Entry: entry})
	}
	body, err := json.Marshal(resp)
	if err != nil {
		g.fail(w, r, err)
		return
	}
	serve(w, "application/json", body)
}

// fail reports a request the gateway could not answer. Only a resource the
// mirror does not hold is a 404: anything else is the gateway's failure,
// which a reader must not mistake for a missing tile.
func (g *Gateway) fail(w http.ResponseWriter, r *http.Request, err error) {
	if g.Logf != nil {
		g.Logf("%s: %v", r.URL.Path, err)
	}
	if errors.Is(err, ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "mirror unavailable", http.StatusServiceUnavailable)
}

// serve writes a complete response body.
func serve(w http.ResponseWriter, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Write(data)
}
