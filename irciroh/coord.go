package irciroh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/postcard"
)

// ALPNCoord is the application-layer protocol name for direct authenticated
// coordinator RPCs (sequenced CAS, task leases, and fencing). Register
// [Node.CoordHandler] under it on the endpoint's router.
const ALPNCoord = "irciroh/coord/1"

const (
	coordVersion     uint8 = 1
	maxCoordRequest        = 64 << 10
	maxCoordResponse       = 256 << 10
	maxCoordServing        = 16
	coordTimeout           = 30 * time.Second
)

// ErrNoCoordHandler is returned when a peer dials [ALPNCoord] on a node that
// has not registered a handler via [Node.SetCoordHandler].
var ErrNoCoordHandler = errors.New("no coordinator handler registered")

// CoordHandler handles one authenticated coordinator request from sender.
type CoordHandler func(ctx context.Context, sender [32]byte, req []byte) ([]byte, error)

type coordRequest struct {
	Version uint8
	Payload []byte
}

type coordResponse struct {
	Version uint8
	OK      bool
	Payload []byte
	Err     string
}

// SetCoordHandler installs h to serve incoming [ALPNCoord] requests. Passing
// nil disables coordinator handling.
func (n *Node) SetCoordHandler(h CoordHandler) {
	n.cmu.Lock()
	n.coordFn = h
	n.cmu.Unlock()
}

func (n *Node) getCoordHandler() CoordHandler {
	n.cmu.Lock()
	h := n.coordFn
	n.cmu.Unlock()
	return h
}

// CoordHandler returns the protocol handler for coordinator RPCs. Register it
// under [ALPNCoord] on the endpoint's router.
func (n *Node) CoordHandler() iroh.ProtocolHandler {
	return coordProtocolHandler{node: n, serving: make(chan struct{}, maxCoordServing)}
}

type coordProtocolHandler struct {
	node    *Node
	serving chan struct{}
}

func (h coordProtocolHandler) Accept(ctx context.Context, conn *iroh.Conn) error {
	// Wait for the QUIC handshake so RemoteID is authenticated.
	select {
	case <-conn.HandshakeComplete():
	case <-ctx.Done():
		return ctx.Err()
	case <-conn.Context().Done():
		return conn.Context().Err()
	}
	sender := conn.RemoteID().Bytes()
	for {
		stream, err := conn.AcceptStream(ctx)
		if err != nil {
			return nil
		}
		select {
		case h.serving <- struct{}{}:
		default:
			stream.CancelRead(0)
			_ = stream.Close()
			continue
		}
		go func() {
			defer func() { <-h.serving }()
			defer stream.Close()
			_ = h.serve(ctx, sender, stream)
		}()
	}
}

func (h coordProtocolHandler) serve(ctx context.Context, sender [32]byte, stream *iroh.Stream) error {
	if err := stream.SetDeadline(time.Now().Add(coordTimeout)); err != nil {
		return err
	}
	b, err := io.ReadAll(io.LimitReader(stream, maxCoordRequest+64))
	if err != nil {
		return err
	}
	var req coordRequest
	if len(b) > maxCoordRequest+32 || postcard.Unmarshal(b, &req) != nil || req.Version != coordVersion || len(req.Payload) > maxCoordRequest {
		return writeCoordResponse(stream, coordResponse{Version: coordVersion, Err: "malformed coord request"})
	}
	fn := h.node.getCoordHandler()
	if fn == nil {
		return writeCoordResponse(stream, coordResponse{Version: coordVersion, Err: ErrNoCoordHandler.Error()})
	}
	reqCtx, cancel := context.WithTimeout(ctx, coordTimeout)
	defer cancel()
	resp, err := fn(reqCtx, sender, req.Payload)
	if err != nil {
		return writeCoordResponse(stream, coordResponse{Version: coordVersion, Err: err.Error()})
	}
	if len(resp) > maxCoordResponse {
		return writeCoordResponse(stream, coordResponse{Version: coordVersion, Err: ErrTooLarge.Error()})
	}
	return writeCoordResponse(stream, coordResponse{Version: coordVersion, OK: true, Payload: resp})
}

func writeCoordResponse(stream *iroh.Stream, resp coordResponse) error {
	b, err := postcard.Marshal(resp)
	if err != nil {
		return err
	}
	if _, err := stream.Write(b); err != nil {
		return err
	}
	return stream.CloseWrite()
}

// CallCoord sends req to peer over an authenticated [ALPNCoord] QUIC stream
// and returns the response payload. The connection's authenticated endpoint
// identity is verified against peer.ID.
func (n *Node) CallCoord(ctx context.Context, peer netaddr.EndpointAddr, req []byte) ([]byte, error) {
	if len(req) > maxCoordRequest {
		return nil, fmt.Errorf("call coord %s: %d bytes: %w", peer.ID.Short(), len(req), ErrTooLarge)
	}
	rawReq, err := postcard.Marshal(coordRequest{Version: coordVersion, Payload: req})
	if err != nil {
		return nil, fmt.Errorf("encode coord request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, coordTimeout)
	defer cancel()
	conn, err := n.ep.Connect(ctx, peer, ALPNCoord)
	if err != nil {
		return nil, fmt.Errorf("dial coord %s: %w", peer.ID.Short(), err)
	}
	defer conn.Close()
	if conn.RemoteID() != peer.ID {
		return nil, fmt.Errorf("dial coord %s: %w", peer.ID.Short(), ErrPeer)
	}
	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, fmt.Errorf("open coord stream to %s: %w", peer.ID.Short(), err)
	}
	defer stream.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = stream.SetDeadline(deadline)
	}
	if _, err := stream.Write(rawReq); err != nil {
		return nil, fmt.Errorf("write coord request to %s: %w", peer.ID.Short(), err)
	}
	if err := stream.CloseWrite(); err != nil {
		return nil, fmt.Errorf("close coord write to %s: %w", peer.ID.Short(), err)
	}
	// Allow headroom for postcard framing around maxCoordResponse.
	const maxWireResp = maxCoordResponse + 4096
	b, err := io.ReadAll(io.LimitReader(stream, maxWireResp+1))
	if err != nil {
		return nil, fmt.Errorf("read coord response from %s: %w", peer.ID.Short(), err)
	}
	if len(b) > maxWireResp {
		return nil, fmt.Errorf("coord response from %s: %w", peer.ID.Short(), ErrTooLarge)
	}
	var resp coordResponse
	if err := postcard.Unmarshal(b, &resp); err != nil || resp.Version != coordVersion {
		return nil, fmt.Errorf("malformed coord response from %s", peer.ID.Short())
	}
	if !resp.OK {
		if resp.Err == ErrNoCoordHandler.Error() {
			return nil, fmt.Errorf("coord %s: %w", peer.ID.Short(), ErrNoCoordHandler)
		}
		return nil, fmt.Errorf("coord %s: %s", peer.ID.Short(), resp.Err)
	}
	if len(resp.Payload) > maxCoordResponse {
		return nil, fmt.Errorf("coord response from %s: %w", peer.ID.Short(), ErrTooLarge)
	}
	return resp.Payload, nil
}
