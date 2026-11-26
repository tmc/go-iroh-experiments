package torrentiroh

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/iroh"
)

// ALPN is the availability protocol torrentiroh runs beside the standard iroh
// blob protocol. Pieces themselves move over [blobs.ALPN]; this protocol only
// answers "which pieces do you have".
const ALPN = "torrentiroh/1"

// haveVersion is the version byte of both availability messages.
const haveVersion = 1

// nonceSize is the length of the per-request nonce that binds a response to
// its request.
const nonceSize = 32

// Message framing. Both messages carry every length they need, so neither
// side has to close its send side to signal the end of a message and neither
// can be stalled by a peer that simply stops writing.
const (
	haveRequestSize    = 1 + blobs.HashSize + nonceSize
	haveResponseHeader = 1 + blobs.HashSize + nonceSize + 4 + 8 + 4
	maxHaveBitfield    = (MaxManifestPieces + 7) / 8
)

// ErrHave reports a malformed or unusable availability exchange.
var ErrHave = errors.New("torrentiroh: invalid availability response")

// A Bitfield reports which pieces of a manifest a peer holds, one bit per
// piece in manifest order, most significant bit first within each byte.
//
// A bitfield is ephemeral scheduling data, not a promise: a peer may lose a
// piece, and only the piece hash decides whether fetched bytes are accepted.
type Bitfield []byte

// NewBitfield returns a bitfield sized for n pieces with no bits set.
func NewBitfield(n int) Bitfield { return make(Bitfield, (n+7)/8) }

// Has reports whether bit i is set. An out-of-range index reports false.
func (b Bitfield) Has(i int) bool {
	if i < 0 || i/8 >= len(b) {
		return false
	}
	return b[i/8]&(1<<(7-uint(i%8))) != 0
}

// Set sets bit i. An out-of-range index is ignored.
func (b Bitfield) Set(i int) {
	if i < 0 || i/8 >= len(b) {
		return
	}
	b[i/8] |= 1 << (7 - uint(i%8))
}

// Count returns the number of set bits.
func (b Bitfield) Count() int {
	n := 0
	for _, x := range b {
		for ; x != 0; x &= x - 1 {
			n++
		}
	}
	return n
}

// Complete reports whether the first n bits are all set.
func (b Bitfield) Complete(n int) bool {
	for i := range n {
		if !b.Has(i) {
			return false
		}
	}
	return true
}

// A HaveRequest asks a peer which pieces of one manifest it holds.
type HaveRequest struct {
	Manifest blobs.Hash
	Nonce    [nonceSize]byte
}

// A HaveResponse answers a HaveRequest. It echoes the manifest and nonce so a
// response cannot be replayed from another request or another torrent.
//
// Generation increases each time the responder gains a piece of this manifest.
// It lets a client ignore a stale response that overtakes a fresher one.
type HaveResponse struct {
	Manifest   blobs.Hash
	Nonce      [nonceSize]byte
	PieceCount uint32
	Generation uint64
	Bits       Bitfield
}

func (r HaveRequest) marshal() []byte {
	b := make([]byte, 0, 1+blobs.HashSize+nonceSize)
	b = append(b, haveVersion)
	b = append(b, r.Manifest[:]...)
	b = append(b, r.Nonce[:]...)
	return b
}

func parseHaveRequest(b []byte) (HaveRequest, error) {
	if len(b) != haveRequestSize {
		return HaveRequest{}, fmt.Errorf("%w: request is %d bytes", ErrHave, len(b))
	}
	if b[0] != haveVersion {
		return HaveRequest{}, fmt.Errorf("%w: unknown request version %d", ErrHave, b[0])
	}
	var r HaveRequest
	r.Manifest = blobs.HashFromBytes([blobs.HashSize]byte(b[1 : 1+blobs.HashSize]))
	copy(r.Nonce[:], b[1+blobs.HashSize:])
	return r, nil
}

func (r HaveResponse) marshal() []byte {
	b := make([]byte, 0, 1+blobs.HashSize+nonceSize+4+8+4+len(r.Bits))
	b = append(b, haveVersion)
	b = append(b, r.Manifest[:]...)
	b = append(b, r.Nonce[:]...)
	b = binary.BigEndian.AppendUint32(b, r.PieceCount)
	b = binary.BigEndian.AppendUint64(b, r.Generation)
	b = binary.BigEndian.AppendUint32(b, uint32(len(r.Bits)))
	return append(b, r.Bits...)
}

// parseHaveResponse decodes a response and checks it against the request it
// answers. want is the piece count the client already validated in the
// manifest, so a peer cannot inflate the bitfield.
func parseHaveResponse(b []byte, req HaveRequest, want int) (HaveResponse, error) {
	const fixed = 1 + blobs.HashSize + nonceSize + 4 + 8 + 4
	if len(b) < fixed {
		return HaveResponse{}, fmt.Errorf("%w: response is %d bytes", ErrHave, len(b))
	}
	if b[0] != haveVersion {
		return HaveResponse{}, fmt.Errorf("%w: unknown response version %d", ErrHave, b[0])
	}
	var r HaveResponse
	r.Manifest = blobs.HashFromBytes([blobs.HashSize]byte(b[1 : 1+blobs.HashSize]))
	copy(r.Nonce[:], b[1+blobs.HashSize:1+blobs.HashSize+nonceSize])
	rest := b[1+blobs.HashSize+nonceSize:]
	r.PieceCount = binary.BigEndian.Uint32(rest[:4])
	r.Generation = binary.BigEndian.Uint64(rest[4:12])
	n := binary.BigEndian.Uint32(rest[12:16])
	rest = rest[16:]
	if uint32(len(rest)) != n {
		return HaveResponse{}, fmt.Errorf("%w: bitfield is %d bytes, declared %d", ErrHave, len(rest), n)
	}
	if r.Manifest != req.Manifest {
		return HaveResponse{}, fmt.Errorf("%w: response names a different manifest", ErrHave)
	}
	if r.Nonce != req.Nonce {
		return HaveResponse{}, fmt.Errorf("%w: response nonce does not match the request", ErrHave)
	}
	// A peer that does not know the torrent cannot know its piece count, so
	// a zero count with an empty bitfield is the canonical "nothing" answer.
	if r.PieceCount == 0 && len(rest) == 0 {
		r.Bits = Bitfield{}
		return r, nil
	}
	if int(r.PieceCount) != want {
		return HaveResponse{}, fmt.Errorf("%w: piece count %d, manifest has %d", ErrHave, r.PieceCount, want)
	}
	if len(rest) != (want+7)/8 {
		return HaveResponse{}, fmt.Errorf("%w: bitfield is %d bytes, want %d for %d pieces", ErrHave, len(rest), (want+7)/8, want)
	}
	// Padding bits past the last piece must be zero, so one bitfield has one
	// encoding and a peer cannot smuggle data in the tail.
	if want%8 != 0 && len(rest) > 0 {
		if rest[len(rest)-1]&(0xff>>uint(want%8)) != 0 {
			return HaveResponse{}, fmt.Errorf("%w: padding bits are set", ErrHave)
		}
	}
	r.Bits = Bitfield(rest)
	return r, nil
}

// RequestHave asks the peer on s for its availability bitfield for manifest,
// which must have pieces pieces.
//
// Both messages are self-delimiting, so this neither depends on the peer
// closing its send side nor lets a peer stall the caller with a partial
// message: every read is for a known number of bytes and is bounded by ctx.
func RequestHave(ctx context.Context, s blobs.BidiStream, manifest blobs.Hash, pieces int) (HaveResponse, error) {
	req := HaveRequest{Manifest: manifest}
	if _, err := rand.Read(req.Nonce[:]); err != nil {
		return HaveResponse{}, err
	}
	setDeadline(ctx, s)
	if _, err := s.Write(req.marshal()); err != nil {
		return HaveResponse{}, fmt.Errorf("torrentiroh: write have request: %w", err)
	}
	header := make([]byte, haveResponseHeader)
	if _, err := io.ReadFull(s, header); err != nil {
		return HaveResponse{}, fmt.Errorf("torrentiroh: read have response: %w", err)
	}
	n := binary.BigEndian.Uint32(header[haveResponseHeader-4:])
	if n > maxHaveBitfield {
		return HaveResponse{}, fmt.Errorf("%w: bitfield claims %d bytes", ErrHave, n)
	}
	data := make([]byte, haveResponseHeader+int(n))
	copy(data, header)
	if _, err := io.ReadFull(s, data[haveResponseHeader:]); err != nil {
		return HaveResponse{}, fmt.Errorf("torrentiroh: read bitfield: %w", err)
	}
	return parseHaveResponse(data, req, pieces)
}

// setDeadline propagates a context deadline to a stream that supports one, so
// a peer that stops writing cannot hold a request open past its timeout.
func setDeadline(ctx context.Context, s any) {
	deadline, ok := ctx.Deadline()
	if !ok {
		return
	}
	if d, ok := s.(interface{ SetDeadline(time.Time) error }); ok {
		_ = d.SetDeadline(deadline)
	}
}

// An Availability answers availability queries for torrents this endpoint
// knows about. [Client] implements it.
type Availability interface {
	// Have returns the local availability for manifest. An unknown manifest
	// reports ok false rather than an error: not knowing a torrent is a
	// normal answer, not a failure.
	Have(ctx context.Context, manifest blobs.Hash) (bits Bitfield, pieces int, generation uint64, ok bool, err error)
}

// A Handler serves ALPN on an iroh router, answering availability queries from
// an Availability. It reveals only what the responder already announced to a
// tracker at coarser granularity: which pieces of a named torrent it holds.
type Handler struct {
	Source Availability
}

// Accept implements [iroh.ProtocolHandler]. Each accepted stream carries one
// request and one response.
func (h Handler) Accept(ctx context.Context, conn *iroh.Conn) error {
	if h.Source == nil {
		return errors.New("torrentiroh: handler has no availability source")
	}
	for {
		s, err := conn.AcceptStream(ctx)
		if err != nil {
			// The peer closed the connection or the router is shutting
			// down; either way this handler is done.
			return nil
		}
		go func() {
			defer s.Close()
			_ = h.serve(ctx, s)
		}()
	}
}

func (h Handler) serve(ctx context.Context, s blobs.BidiStream) error {
	setDeadline(ctx, s)
	data := make([]byte, haveRequestSize)
	if _, err := io.ReadFull(s, data); err != nil {
		return err
	}
	req, err := parseHaveRequest(data)
	if err != nil {
		return err
	}
	bits, pieces, generation, ok, err := h.Source.Have(ctx, req.Manifest)
	if err != nil {
		return err
	}
	if !ok {
		// An unknown torrent is answered with an empty bitfield of length
		// zero: the requester learns nothing was withheld and needs no
		// special case for "peer does not know this manifest".
		bits, pieces, generation = Bitfield{}, 0, 0
	}
	resp := HaveResponse{
		Manifest:   req.Manifest,
		Nonce:      req.Nonce,
		PieceCount: uint32(pieces),
		Generation: generation,
		Bits:       bits,
	}
	_, err = s.Write(resp.marshal())
	return err
}
