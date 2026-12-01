package irohtailnet

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestIDHandler(t *testing.T) {
	who := fakeWhoIs{
		"100.64.0.1:1": user("alice@example.com"),
		"100.64.0.2:1": user("mallory@example.com"),
	}
	admit := &Admit{WhoIs: who, Allow: Allowlist{"alice@example.com"}}
	h := IDHandler(admit, []string{"100.64.0.9", "box.tail.ts.net."}, IDInfo{ID: "abc", UDP: 7400})
	tests := []struct {
		name   string
		remote string
		host   string
		header map[string]string
		path   string
		want   int
	}{
		{"allowed by ip host", "100.64.0.1:1", "100.64.0.9:7401", nil, IDPath, 200},
		{"allowed by name", "100.64.0.1:1", "BOX.tail.ts.net:7401", nil, IDPath, 200},
		{"other host", "100.64.0.1:1", "evil.example:7401", nil, IDPath, 421},
		{"cross-site browser request", "100.64.0.1:1", "100.64.0.9:7401", map[string]string{"Sec-Fetch-Site": "cross-site"}, IDPath, 403},
		{"same-origin browser request", "100.64.0.1:1", "100.64.0.9:7401", map[string]string{"Sec-Fetch-Site": "same-origin"}, IDPath, 200},
		{"not allowed", "100.64.0.2:1", "100.64.0.9:7401", nil, IDPath, 403},
		{"identity header ignored", "100.64.0.2:1", "100.64.0.9:7401", map[string]string{"Tailscale-User-Login": "alice@example.com"}, IDPath, 403},
		{"unknown caller", "100.64.0.3:1", "100.64.0.9:7401", nil, IDPath, 403},
		{"other path", "100.64.0.1:1", "100.64.0.9:7401", nil, "/", 404},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "http://"+tt.host+tt.path, nil)
			r.Host = tt.host
			r.RemoteAddr = tt.remote
			for k, v := range tt.header {
				r.Header.Set(k, v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tt.want {
				t.Fatalf("status = %d, want %d (body %q)", w.Code, tt.want, w.Body.String())
			}
			if tt.want == 200 && !strings.Contains(w.Body.String(), `"id":"abc"`) {
				t.Fatalf("body = %q", w.Body.String())
			}
		})
	}
}
