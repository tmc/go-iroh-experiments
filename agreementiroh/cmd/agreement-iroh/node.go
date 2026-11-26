package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/agreementiroh"
	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/endpointticket"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// blockJSON is how the HTTP API reports one block. Block and Certificate
// carry the wire encodings, so a client can verify the certificate itself
// rather than trusting the fields beside them.
type blockJSON struct {
	Round       uint64   `json:"round"`
	Hash        string   `json:"hash"`
	Prev        string   `json:"prev"`
	Proposer    string   `json:"proposer,omitempty"`
	Entries     []string `json:"entries,omitempty"`
	Checkpoint  string   `json:"checkpoint"`
	TreeSize    int64    `json:"treeSize"`
	Weight      uint64   `json:"weight"`
	Block       string   `json:"block"`
	Certificate string   `json:"certificate"`
}

func newBlockJSON(b agreementiroh.Block, cert agreementiroh.Certificate) (blockJSON, error) {
	blockData, err := b.MarshalBinary()
	if err != nil {
		return blockJSON{}, err
	}
	certData, err := cert.MarshalBinary()
	if err != nil {
		return blockJSON{}, err
	}
	cp, err := b.Tree()
	if err != nil {
		return blockJSON{}, err
	}
	view := blockJSON{
		Round:       b.Round,
		Hash:        hexOf(b.Hash()),
		Prev:        hexOf(b.Prev),
		Checkpoint:  string(b.Checkpoint),
		TreeSize:    cp.Tree.N,
		Weight:      cert.Weight(),
		Block:       hex.EncodeToString(blockData),
		Certificate: hex.EncodeToString(certData),
	}
	if !b.Proposer.IsZero() {
		view.Proposer = b.Proposer.String()
	}
	for _, e := range b.Entries {
		view.Entries = append(view.Entries, e.String())
	}
	return view, nil
}

func hexOf(b [32]byte) string { return hex.EncodeToString(b[:]) }

func runNode(args []string) error {
	fs := newFlagSet("node")
	genesisFile := fs.String("genesis", "genesis.json", "genesis file")
	keyFile := fs.String("key", "node.key", "endpoint secret key file")
	bootstrap := fs.String("bootstrap", "", "comma-separated endpoint tickets or ids to bootstrap gossip from")
	listen := fs.String("listen", "127.0.0.1:0", "HTTP address to serve the node API on")
	bind := fs.String("bind", "", "iroh UDP bind address (default: any)")
	fs.Parse(args)

	g, err := readGenesis(*genesisFile)
	if err != nil {
		return err
	}
	sk, err := loadOrCreateKey(*keyFile)
	if err != nil {
		return err
	}
	if g.Stake[sk.Public().EndpointID()] == 0 {
		return fmt.Errorf("account %v holds no stake in %s", sk.Public().EndpointID(), *genesisFile)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	opts := []iroh.Option{iroh.WithSecretKey(sk)}
	if *bind != "" {
		addr, err := netip.ParseAddrPort(*bind)
		if err != nil {
			return fmt.Errorf("parse -bind: %w", err)
		}
		opts = append(opts, iroh.WithBindAddr(addr))
	}
	ep, err := iroh.Bind(ctx, opts...)
	if err != nil {
		return fmt.Errorf("bind endpoint: %w", err)
	}
	defer ep.Shutdown(context.Background())

	// Committed blocks with certificates exceed iroh-gossip's 4 KiB default.
	gg := gossip.NewGossip(ep, gossip.WithMaxMessageSize(1<<20))
	router, err := iroh.NewRouter(ep, map[string]iroh.ProtocolHandler{gossip.ALPN: gg.Handler()}, nil)
	if err != nil {
		return fmt.Errorf("start router: %w", err)
	}
	defer router.Shutdown(context.Background())

	peers, err := parseBootstrap(*bootstrap)
	if err != nil {
		return err
	}
	topic, err := agreementiroh.GossipTransport(ctx, gg, g, peers)
	if err != nil {
		return err
	}
	defer topic.Close()

	store, err := blobs.NewMemStore()
	if err != nil {
		return err
	}
	node, err := agreementiroh.NewNode(sk, topic, store, g, agreementiroh.DefaultParams())
	if err != nil {
		return err
	}

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer ln.Close()

	fmt.Printf("endpoint %v\n", ep.ID())
	fmt.Printf("dial     %v@%v\n", ep.ID(), ep.LocalAddr())
	fmt.Printf("ticket   %s\n", endpointticket.Encode(ep.Addr()))
	fmt.Printf("origin   %s\n", g.Origin())
	fmt.Printf("http     http://%s\n", ln.Addr())

	srv := &http.Server{Handler: nodeHandler(node, g, agreementiroh.DefaultParams())}
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()
	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("http: %v", err)
		}
	}()

	if err := node.Run(ctx); err != nil && !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// parseBootstrap accepts endpoint tickets and "endpointid@host:port"
// pairs, the two forms a node prints at startup.
func parseBootstrap(s string) ([]netaddr.EndpointAddr, error) {
	var out []netaddr.EndpointAddr
	for field := range strings.SplitSeq(s, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		if addr, err := endpointticket.Decode(field); err == nil {
			out = append(out, addr)
			continue
		}
		id, hostport, ok := strings.Cut(field, "@")
		if !ok {
			return nil, fmt.Errorf("parse -bootstrap %q: want a ticket or endpointid@host:port", field)
		}
		endpoint, err := key.ParseEndpointID(id)
		if err != nil {
			return nil, fmt.Errorf("parse -bootstrap %q: %w", field, err)
		}
		ipp, err := netip.ParseAddrPort(hostport)
		if err != nil {
			return nil, fmt.Errorf("parse -bootstrap %q: %w", field, err)
		}
		out = append(out, netaddr.NewEndpointAddr(endpoint).WithIP(ipp))
	}
	return out, nil
}

func nodeHandler(node *agreementiroh.Node, g agreementiroh.Genesis, p agreementiroh.Params) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /genesis", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, g)
	})
	mux.HandleFunc("GET /params", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, p)
	})
	mux.HandleFunc("GET /head", func(w http.ResponseWriter, r *http.Request) {
		block, cert, ok := node.Head()
		if !ok {
			http.Error(w, tlogiroh.ErrNoCheckpoint.Error(), http.StatusNotFound)
			return
		}
		view, err := newBlockJSON(block, cert)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, view)
	})
	mux.HandleFunc("GET /blocks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		flusher, _ := w.(http.Flusher)
		for block, cert := range node.Blocks(r.Context()) {
			view, err := newBlockJSON(block, cert)
			if err != nil {
				return
			}
			if err := enc.Encode(view); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
	})
	mux.HandleFunc("POST /submit", func(w http.ResponseWriter, r *http.Request) {
		entry, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		hash, err := node.Submit(r.Context(), entry)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		writeJSON(w, map[string]string{"hash": hash.String()})
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "\t")
	enc.Encode(v)
}
