package sumdbiroh

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/mod/sumdb"
)

// Control paths served by Gateway alongside the GOSUMDB wire protocol.
// They cannot collide with Go sumdb paths (/latest, /lookup/..., /tile/...).
const (
	TicketPath = "/@ticket"
	StatusPath = "/@status"
)

// GatewayStatus is the JSON payload returned by GET /@status.
type GatewayStatus struct {
	Status
	Endpoint string `json:"endpoint,omitempty"`
	Ticket   string `json:"ticket,omitempty"`
	Peers    int    `json:"peers"`
	Ready    bool   `json:"ready"`
}

// Gateway serves the Go checksum database wire protocol (/latest,
// /lookup/<mod>@<ver>, /tile/<H>/<L>/<K>[.p/<W>]) from a verified Mirror, as
// well as /sumdb/<name>/... passthrough paths for GOPROXY integration and the
// /@ticket and /@status inspection endpoints.
//
// Point an unmodified go toolchain at a running gateway:
//
//	GOSUMDB="sum.golang.org http://127.0.0.1:8091" go mod download
type Gateway struct {
	// Mirror backs all sumdb protocol requests.
	Mirror *Mirror

	// SumDBName is the database name matched under /sumdb/<name>/...
	// (defaults to DefaultSumDBName).
	SumDBName string

	// Ticket, when non-nil, returns the node's endpoint ticket for /@ticket
	// and /@status.
	Ticket func() string

	// Endpoint, when non-nil, returns the node's endpoint ID string for /@status.
	Endpoint func() string

	// PeerCount, when non-nil, returns the number of connected/known peers for /@status.
	PeerCount func() int

	// Logf, when non-nil, logs gateway errors.
	Logf func(format string, args ...any)

	once   sync.Once
	server *sumdb.Server
}

func (g *Gateway) sumdbServer() *sumdb.Server {
	g.once.Do(func() {
		g.server = sumdb.NewServer(g.Mirror)
	})
	return g.server
}

// ServeHTTP implements http.Handler.
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	switch r.URL.Path {
	case TicketPath:
		g.serveTicket(w)
		return
	case StatusPath:
		g.serveStatus(w)
		return
	}

	// Support /sumdb/<name>/... paths so a GOPROXY can delegate directly to
	// this gateway.
	name := g.SumDBName
	if name == "" {
		name = DefaultSumDBName
	}
	prefix := "/sumdb/" + name
	if strings.HasPrefix(r.URL.Path, prefix+"/") {
		sub := strings.TrimPrefix(r.URL.Path, prefix)
		if sub == "/supported" {
			w.WriteHeader(http.StatusOK)
			return
		}
		r2 := r.Clone(r.Context())
		u := *r.URL
		u.Path = sub
		r2.URL = &u
		g.serveSumDB(w, r2)
		return
	}

	g.serveSumDB(w, r)
}

func (g *Gateway) serveSumDB(w http.ResponseWriter, r *http.Request) {
	if g.Mirror == nil {
		http.Error(w, "mirror unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.URL.Path == "/latest" {
		w.Header().Set("Cache-Control", "no-store")
	} else if strings.HasPrefix(r.URL.Path, "/tile/") && !strings.Contains(r.URL.Path, ".p/") {
		w.Header().Set("Cache-Control", "public, max-age=604800, immutable")
	}
	g.sumdbServer().ServeHTTP(w, r)
}

func (g *Gateway) serveTicket(w http.ResponseWriter) {
	if g.Ticket == nil {
		http.Error(w, "ticket unavailable", http.StatusNotFound)
		return
	}
	t := g.Ticket()
	if t == "" {
		http.Error(w, "ticket unavailable", http.StatusNotFound)
		return
	}
	body := []byte(t + "\n")
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Write(body)
}

func (g *Gateway) serveStatus(w http.ResponseWriter) {
	var gs GatewayStatus
	if g.Endpoint != nil {
		gs.Endpoint = g.Endpoint()
	}
	if g.Ticket != nil {
		gs.Ticket = g.Ticket()
	}
	if g.PeerCount != nil {
		gs.Peers = g.PeerCount()
	}
	if g.Mirror != nil {
		st, err := g.Mirror.Status()
		if err == nil {
			gs.Status = st
			gs.Ready = true
		} else if !errors.Is(err, ErrNoCheckpoint) && g.Logf != nil {
			g.Logf("status: %v", err)
		}
	}
	body, err := json.MarshalIndent(gs, "", "  ")
	if err != nil {
		http.Error(w, "marshal status", http.StatusInternalServerError)
		return
	}
	body = append(body, '\n')
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.Write(body)
}
