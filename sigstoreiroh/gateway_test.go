package sigstoreiroh

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestGatewaySearch checks the search extension the tlog-tiles read API
// does not define: a hit carries the entry, and a miss carries the manifest
// it was answered under.
func TestGatewaySearch(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 300)
	m := newTestMirror(t, log)
	status := ingest(t, ctx, m, l)
	srv := httptest.NewServer(&Gateway{Mirror: m})
	defer srv.Close()

	get := func(path string) (int, []byte) {
		t.Helper()
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, body
	}

	var answer searchResponse
	code, body := get(SearchPath + hex.EncodeToString(testDigestBytes(7)))
	if code != http.StatusOK {
		t.Fatalf("search status = %d", code)
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Entries) != 1 || answer.Entries[0].Index != 7 {
		t.Fatalf("search answer = %+v, want one entry at 7", answer.Entries)
	}
	if answer.Manifest != status.Manifest.String() {
		t.Errorf("search answer names manifest %s, head is %s", answer.Manifest, status.Manifest)
	}

	code, body = get(SearchPath + hex.EncodeToString(make([]byte, 32)))
	if code != http.StatusOK {
		t.Fatalf("negative search status = %d", code)
	}
	answer = searchResponse{}
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatal(err)
	}
	if len(answer.Entries) != 0 {
		t.Fatalf("negative search returned %d entries", len(answer.Entries))
	}
	if answer.Manifest != status.Manifest.String() || answer.Size != status.Size {
		t.Errorf("negative answer = %+v, want manifest %s size %d", answer, status.Manifest, status.Size)
	}

	for _, tt := range []struct {
		path string
		code int
	}{
		{"/search/not-hex", http.StatusBadRequest},
		{"/tile/0/999", http.StatusNotFound},
		{"/tile/nonsense", http.StatusNotFound},
		{"/elsewhere", http.StatusNotFound},
	} {
		if code, _ := get(tt.path); code != tt.code {
			t.Errorf("GET %s = %d, want %d", tt.path, code, tt.code)
		}
	}
}

// TestRewriteTrustedRoot checks that pointing a trusted root at a gateway
// changes the base URL and nothing else.
func TestRewriteTrustedRoot(t *testing.T) {
	const input = `{
	  "mediaType": "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
	  "tlogs": [
	    {"baseUrl": "https://rekor.sigstore.dev", "logId": {"keyId": "AAA="}},
	    {"baseUrl": "https://log2025-1.rekor.sigstore.dev", "publicKey": {"rawBytes": "BBB="}}
	  ]
	}`
	out, err := RewriteTrustedRoot([]byte(input), RekorOrigin, "http://127.0.0.1:8100/")
	if err != nil {
		t.Fatal(err)
	}
	var root struct {
		MediaType string `json:"mediaType"`
		Tlogs     []struct {
			BaseURL   string `json:"baseUrl"`
			PublicKey struct {
				RawBytes string `json:"rawBytes"`
			} `json:"publicKey"`
		} `json:"tlogs"`
	}
	if err := json.Unmarshal(out, &root); err != nil {
		t.Fatal(err)
	}
	if root.MediaType == "" {
		t.Error("rewriting dropped the media type")
	}
	if got := root.Tlogs[0].BaseURL; got != "https://rekor.sigstore.dev" {
		t.Errorf("unrelated log base URL = %q, want it untouched", got)
	}
	if got := root.Tlogs[1].BaseURL; got != "http://127.0.0.1:8100" {
		t.Errorf("rewritten base URL = %q", got)
	}
	if got := root.Tlogs[1].PublicKey.RawBytes; got != "BBB=" {
		t.Errorf("rewriting changed the log key to %q", got)
	}
	if _, err := RewriteTrustedRoot([]byte(input), "no.such.log", "http://127.0.0.1:8100"); err == nil {
		t.Error("rewriting a root with no matching log succeeded")
	}
	if _, err := RewriteTrustedRoot([]byte("not json"), RekorOrigin, "http://127.0.0.1:8100"); err == nil {
		t.Error("rewriting invalid JSON succeeded")
	}
}
