package irohtailnet

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// IDPath is where an [IDHandler] answers.
const IDPath = "/irohtailnet/v1/id"

// IDInfo is what a device's ID endpoint reports: the iroh endpoint ID it
// runs and the tailnet UDP port its [Transport] listens on. A peer does not
// need to trust it: dialing that ID checks it in the TLS handshake, so a
// device that names someone else's ID gets nothing but a failed dial.
type IDInfo struct {
	ID  string `json:"id"`
	UDP uint16 `json:"udp"`
}

// A Checker decides whether the tailnet peer at remoteAddr, an ip:port,
// may be answered, and returns who it is. [*Admit] is one.
type Checker interface {
	Check(ctx context.Context, remoteAddr string) (Identity, error)
}

// IDHandler serves info at [IDPath] to callers admit allows.
//
// It answers 421 to a request whose Host is not one of hosts (the device's
// tailnet IPs and names, without port), so a request forwarded under some
// other name is never answered as this device. It answers 403 to a
// request a browser marks Sec-Fetch-Site: cross-site, so no web page a
// tailnet user visits can read it, and 403 to a caller admit refuses. The
// caller is identified by WhoIs on the connection's own address; no header
// is ever taken as identity.
func IDHandler(admit Checker, hosts []string, info IDInfo) http.Handler {
	ok := make(map[string]bool, len(hosts))
	for _, h := range hosts {
		ok[normHost(h)] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok[normHost(r.Host)] {
			http.Error(w, "misdirected request", http.StatusMisdirectedRequest)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		if _, err := admit.Check(r.Context(), r.RemoteAddr); err != nil {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if r.URL.Path != IDPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(info)
	})
}

// normHost lowercases h and strips a port and a trailing dot.
func normHost(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.TrimSuffix(strings.ToLower(strings.Trim(h, "[]")), ".")
	if a, err := netip.ParseAddr(h); err == nil {
		return a.Unmap().String()
	}
	return h
}
