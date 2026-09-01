// Command custom-link-demo transfers a payload over a selected custom UDP path.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/directpath"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const (
	alpn         = "directpath-custom-link-demo/1"
	payloadBytes = 1 << 20
)

type offer struct {
	EndpointID    string              `json:"endpoint_id"`
	CustomAddress string              `json:"custom_address"`
	Kind          directpath.LinkKind `json:"kind"`
	TransportID   uint64              `json:"transport_id"`
}

type record struct {
	ObservedAt         time.Time           `json:"observed_at"`
	Role               string              `json:"role"`
	OS                 string              `json:"os"`
	Architecture       string              `json:"architecture"`
	GoVersion          string              `json:"go_version"`
	BinarySHA256       string              `json:"binary_sha256"`
	Kind               directpath.LinkKind `json:"kind"`
	TransportID        uint64              `json:"transport_id"`
	DataTransport      string              `json:"data_transport"`
	PacketsSent        uint64              `json:"packets_sent"`
	PacketsReceived    uint64              `json:"packets_received"`
	LastSendError      string              `json:"last_send_error,omitempty"`
	SocketCustomSent   uint64              `json:"socket_custom_sent"`
	SocketCustomRecv   uint64              `json:"socket_custom_received"`
	SocketBlackholed   uint64              `json:"socket_blackholed"`
	PayloadBytes       int                 `json:"payload_bytes"`
	PayloadSHA256      string              `json:"payload_sha256"`
	SelectedCustomPath bool                `json:"selected_custom_path"`
	Verdict            string              `json:"verdict"`
	Error              string              `json:"error,omitempty"`
}

func main() {
	if err := directpath.StartMacApp("DirectPath Link Demo", "com.tmc.directpath.linkdemo"); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := run(context.Background(), os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("usage: custom-link-demo listen|dial")
	}
	switch args[0] {
	case "listen":
		return listen(ctx, args[1:])
	case "dial":
		return dial(ctx, args[1:])
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func listen(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("listen", flag.ContinueOnError)
	kindText := fs.String("kind", "", "awdl or thunderbolt")
	bindText := fs.String("bind", "", "numeric local UDP address host:port")
	interfaceName := fs.String("interface", "", "local network interface for the UDP socket")
	evidenceDir := fs.String("evidence-dir", "", "directory for the durable result")
	timeout := fs.Duration("timeout", 2*time.Minute, "accept timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	kind, id, err := transportForKind(*kindText)
	if err != nil {
		return err
	}
	if *bindText == "" || *evidenceDir == "" {
		return errors.New("bind and evidence-dir are required")
	}
	bind, err := parseUDPAddr(*bindText)
	if err != nil {
		return err
	}
	tx, err := directpath.NewUDPTransportOnInterface(id, kind, bind, *interfaceName)
	if err != nil {
		return err
	}
	defer tx.Close()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	ep, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithCustomTransport(tx),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		return fmt.Errorf("bind endpoint: %w", err)
	}
	defer func() { go ep.Shutdown(context.Background()) }()
	custom, err := endpointCustomAddr(ep.Addr(), id)
	if err != nil {
		return err
	}
	if err := writeJSON(os.Stdout, offer{
		EndpointID:    ep.ID().String(),
		CustomAddress: custom.String(),
		Kind:          kind,
		TransportID:   id,
	}); err != nil {
		return err
	}
	conn, err := ep.Accept(ctx)
	if err != nil {
		return reportFailure(*evidenceDir, "listen", kind, id, tx, ep, fmt.Errorf("accept connection: %w", err))
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return reportFailure(*evidenceDir, "listen", kind, id, tx, ep, fmt.Errorf("accept stream: %w", err))
	}
	defer stream.Close()
	payload := make([]byte, payloadBytes)
	if _, err := io.ReadFull(stream, payload); err != nil {
		return reportFailure(*evidenceDir, "listen", kind, id, tx, ep, fmt.Errorf("read payload: %w", err))
	}
	digest := sha256.Sum256(payload)
	if err := writeAll(stream, digest[:]); err != nil {
		return reportFailure(*evidenceDir, "listen", kind, id, tx, ep, fmt.Errorf("write payload digest: %w", err))
	}
	record, err := recordFor("listen", kind, id, tx, digest, conn)
	if err != nil {
		return reportFailure(*evidenceDir, "listen", kind, id, tx, ep, err)
	}
	return report(*evidenceDir, record)
}

func dial(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("dial", flag.ContinueOnError)
	kindText := fs.String("kind", "", "awdl or thunderbolt")
	bindText := fs.String("bind", "", "numeric local UDP address host:port")
	interfaceName := fs.String("interface", "", "local network interface for the UDP socket")
	peerIDText := fs.String("peer-id", "", "listener endpoint ID")
	peerAddrText := fs.String("peer-addr", "", "listener custom address")
	evidenceDir := fs.String("evidence-dir", "", "directory for the durable result")
	timeout := fs.Duration("timeout", 2*time.Minute, "dial and transfer timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	kind, id, err := transportForKind(*kindText)
	if err != nil {
		return err
	}
	if *bindText == "" || *peerIDText == "" || *peerAddrText == "" || *evidenceDir == "" {
		return errors.New("bind, peer-id, peer-addr, and evidence-dir are required")
	}
	bind, err := parseUDPAddr(*bindText)
	if err != nil {
		return err
	}
	peerID, err := key.ParseEndpointID(*peerIDText)
	if err != nil {
		return fmt.Errorf("parse peer id: %w", err)
	}
	peerAddr, err := netaddr.ParseCustomAddr(*peerAddrText)
	if err != nil {
		return fmt.Errorf("parse peer address: %w", err)
	}
	if peerAddr.ID() != id {
		return fmt.Errorf("peer transport id %d, want %d for %s", peerAddr.ID(), id, kind)
	}
	tx, err := directpath.NewUDPTransportOnInterface(id, kind, bind, *interfaceName)
	if err != nil {
		return err
	}
	defer tx.Close()
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	ep, err := iroh.Bind(ctx,
		iroh.WithALPNs(alpn),
		iroh.WithCustomTransport(tx),
		iroh.WithoutIPTransports(),
		iroh.WithoutRelayTransports(),
	)
	if err != nil {
		return fmt.Errorf("bind endpoint: %w", err)
	}
	defer func() { go ep.Shutdown(context.Background()) }()
	conn, err := connectWithDeadline(ctx, ep, netaddr.NewEndpointAddr(peerID).WithAddrs(peerAddr), alpn)
	if err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("connect custom path: %w", err))
	}
	defer conn.Close()
	if err := waitHandshake(ctx, conn); err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("authenticate custom path: %w", err))
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("open stream: %w", err))
	}
	defer stream.Close()
	payload := make([]byte, payloadBytes)
	if _, err := io.ReadFull(rand.Reader, payload); err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("generate payload: %w", err))
	}
	digest := sha256.Sum256(payload)
	if err := writeAll(stream, payload); err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("write payload: %w", err))
	}
	peerDigest := make([]byte, sha256.Size)
	if _, err := io.ReadFull(stream, peerDigest); err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, fmt.Errorf("read payload digest: %w", err))
	}
	if !bytes.Equal(peerDigest, digest[:]) {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, errors.New("payload digest acknowledgement did not match"))
	}
	record, err := recordFor("dial", kind, id, tx, digest, conn)
	if err != nil {
		return reportFailure(*evidenceDir, "dial", kind, id, tx, ep, err)
	}
	return report(*evidenceDir, record)
}

func waitHandshake(ctx context.Context, conn *iroh.Conn) error {
	select {
	case <-conn.HandshakeComplete():
		return nil
	case <-conn.Context().Done():
		return fmt.Errorf("connection closed during handshake: %w", context.Cause(conn.Context()))
	case <-ctx.Done():
		conn.CloseWithError(0, "")
		return ctx.Err()
	}
}

func connectWithDeadline(ctx context.Context, ep *iroh.Endpoint, addr netaddr.EndpointAddr, alpn string) (*iroh.Conn, error) {
	type result struct {
		conn *iroh.Conn
		err  error
	}
	resultc := make(chan result, 1)
	go func() {
		conn, err := ep.Connect(ctx, addr, alpn)
		resultc <- result{conn: conn, err: err}
	}()
	select {
	case result := <-resultc:
		return result.conn, result.err
	case <-ctx.Done():
		go ep.Shutdown(context.Background())
		return nil, ctx.Err()
	}
}

func transportForKind(text string) (directpath.LinkKind, uint64, error) {
	switch directpath.LinkKind(strings.ToLower(text)) {
	case directpath.AWDL:
		return directpath.AWDL, 0x4157444c, nil
	case directpath.Thunderbolt:
		return directpath.Thunderbolt, 0x54424f4c54, nil
	case directpath.RDMA:
		return "", 0, errors.New("RDMA is UNMEASURED: no RDMA PacketTransport backend is configured")
	default:
		return "", 0, errors.New("kind must be awdl or thunderbolt")
	}
}

func parseUDPAddr(text string) (*net.UDPAddr, error) {
	host, portText, err := net.SplitHostPort(text)
	if err != nil {
		return nil, fmt.Errorf("parse bind address: %w", err)
	}
	port, err := strconv.ParseUint(portText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("parse bind port: %w", err)
	}
	host, zone, _ := strings.Cut(host, "%")
	ip := net.ParseIP(host)
	if ip == nil || ip.IsUnspecified() {
		return nil, errors.New("bind host must be a concrete numeric IP address")
	}
	if ip.To4() != nil && zone != "" {
		return nil, errors.New("IPv4 bind address has a zone")
	}
	return &net.UDPAddr{IP: ip, Port: int(port), Zone: zone}, nil
}

func endpointCustomAddr(addr netaddr.EndpointAddr, id uint64) (netaddr.CustomAddr, error) {
	for _, transportAddr := range addr.Addrs() {
		custom, ok := transportAddr.(netaddr.CustomAddr)
		if ok && custom.ID() == id {
			return custom, nil
		}
	}
	return netaddr.CustomAddr{}, fmt.Errorf("endpoint did not advertise custom transport %d", id)
}

func recordFor(role string, kind directpath.LinkKind, id uint64, tx *directpath.UDPTransport, digest [sha256.Size]byte, conn *iroh.Conn) (record, error) {
	binarySHA256, err := executableSHA256()
	if err != nil {
		return record{}, err
	}
	selected := selectedCustomPath(conn, id)
	stats := tx.Stats()
	verdict := "PASS"
	if !selected {
		verdict = "FAIL"
	}
	return record{
		ObservedAt:         time.Now().UTC(),
		Role:               role,
		OS:                 runtime.GOOS,
		Architecture:       runtime.GOARCH,
		GoVersion:          runtime.Version(),
		BinarySHA256:       binarySHA256,
		Kind:               kind,
		TransportID:        id,
		DataTransport:      "custom-udp",
		PacketsSent:        stats.Sent,
		PacketsReceived:    stats.Received,
		LastSendError:      stats.LastSendError,
		PayloadBytes:       payloadBytes,
		PayloadSHA256:      hex.EncodeToString(digest[:]),
		SelectedCustomPath: selected,
		Verdict:            verdict,
	}, nil
}

func reportFailure(dir, role string, kind directpath.LinkKind, id uint64, tx *directpath.UDPTransport, ep *iroh.Endpoint, cause error) error {
	binarySHA256, err := executableSHA256()
	if err != nil {
		return fmt.Errorf("%w; hash executable: %v", cause, err)
	}
	stats := tx.Stats()
	endpointMetrics := ep.Metrics()
	record := record{
		ObservedAt:       time.Now().UTC(),
		Role:             role,
		OS:               runtime.GOOS,
		Architecture:     runtime.GOARCH,
		GoVersion:        runtime.Version(),
		BinarySHA256:     binarySHA256,
		Kind:             kind,
		TransportID:      id,
		DataTransport:    "custom-udp",
		PacketsSent:      stats.Sent,
		PacketsReceived:  stats.Received,
		LastSendError:    stats.LastSendError,
		SocketCustomSent: endpointMetrics.Socket.SendCustom,
		SocketCustomRecv: endpointMetrics.Socket.RecvDataCustom,
		SocketBlackholed: endpointMetrics.Socket.SendBlackholed,
		PayloadBytes:     payloadBytes,
		Verdict:          "FAIL",
		Error:            cause.Error(),
	}
	if err := writeRecord(dir, record); err != nil {
		return fmt.Errorf("%w; write failure evidence: %v", cause, err)
	}
	if err := writeJSON(os.Stdout, record); err != nil {
		return fmt.Errorf("%w; print failure evidence: %v", cause, err)
	}
	return cause
}

func executableSHA256() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("find executable: %w", err)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("open executable: %w", err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash executable: %w", err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func report(dir string, value record) error {
	if err := writeRecord(dir, value); err != nil {
		return err
	}
	if err := writeJSON(os.Stdout, value); err != nil {
		return err
	}
	if !value.SelectedCustomPath {
		return errors.New("custom path was not selected")
	}
	return nil
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) != 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}

func selectedCustomPath(conn *iroh.Conn, id uint64) bool {
	for _, path := range conn.Paths() {
		custom, ok := path.Addr.(netaddr.CustomAddr)
		if path.Selected && ok && custom.ID() == id {
			return true
		}
	}
	return false
}

func writeRecord(dir string, value record) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create evidence directory: %w", err)
	}
	name := fmt.Sprintf("custom-link-demo-%s-%d.json", value.Role, value.ObservedAt.UnixNano())
	path := filepath.Join(dir, name)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create evidence record: %w", err)
	}
	if err := writeJSON(f, value); err != nil {
		f.Close()
		return fmt.Errorf("write evidence record: %w", err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("sync evidence record: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close evidence record: %w", err)
	}
	return nil
}

func writeJSON(w io.Writer, value any) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(value)
}
