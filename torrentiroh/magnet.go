package torrentiroh

import (
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// MagnetScheme is the URI scheme of a torrentiroh magnet.
const MagnetScheme = "iroh-torrent"

// Magnet limits. A magnet arrives from anywhere, so parsing is bounded before
// anything is decoded and never dials.
const (
	MaxMagnetTrackers    = 16
	MaxMagnetBytes       = 8 << 10
	MaxDisplayNameLength = 256
)

// addrVersion is the version byte of the tracker address encoding.
const addrVersion = 1

// ErrMagnet reports a magnet URI that is malformed or exceeds a limit.
var ErrMagnet = errors.New("torrentiroh: invalid magnet")

var (
	magnetBase32 = base32.StdEncoding.WithPadding(base32.NoPadding)
	magnetBase64 = base64.RawURLEncoding
)

// A Magnet names a torrent and, optionally, where to start looking for it.
//
// Only Manifest is content identity. Trackers are untrusted bootstrap hints
// and DisplayName is untrusted presentation text: substituting either changes
// nothing about which bytes the torrent resolves to.
type Magnet struct {
	Manifest    blobs.Hash
	Trackers    []netaddr.EndpointAddr
	DisplayName string
}

// String returns the canonical URI form of m:
//
//	iroh-torrent:<base32-manifest-hash>[?tr=<addr>&...][&dn=<name>]
//
// The hash is lowercase RFC 4648 base32 without padding and each tracker is
// base64url without padding.
func (m Magnet) String() string {
	var b strings.Builder
	b.WriteString(MagnetScheme)
	b.WriteByte(':')
	b.WriteString(strings.ToLower(magnetBase32.EncodeToString(m.Manifest[:])))
	sep := "?"
	for _, tr := range m.Trackers {
		b.WriteString(sep)
		sep = "&"
		b.WriteString("tr=")
		b.WriteString(magnetBase64.EncodeToString(encodeEndpointAddr(tr)))
	}
	if m.DisplayName != "" {
		b.WriteString(sep)
		b.WriteString("dn=")
		b.WriteString(url.QueryEscape(m.DisplayName))
	}
	return b.String()
}

// ParseMagnet parses a magnet URI. It never resolves names or dials; a
// tracker address is decoded, bounded, and otherwise left untrusted.
//
// A bare base32 manifest hash is also accepted, because local configuration
// may supply the trackers.
func ParseMagnet(text string) (Magnet, error) {
	if len(text) > MaxMagnetBytes {
		return Magnet{}, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrMagnet, len(text), MaxMagnetBytes)
	}
	rest, ok := strings.CutPrefix(text, MagnetScheme+":")
	if !ok {
		// A bare hash is the no-hint form of the same reference.
		if strings.ContainsAny(text, ":?&") {
			return Magnet{}, fmt.Errorf("%w: want %q scheme", ErrMagnet, MagnetScheme)
		}
		rest = text
	}
	hashPart, query, _ := strings.Cut(rest, "?")
	hash, err := parseMagnetHash(hashPart)
	if err != nil {
		return Magnet{}, err
	}
	m := Magnet{Manifest: hash}
	if query == "" {
		return m, nil
	}
	seen := make(map[key.EndpointID]bool)
	for _, param := range strings.Split(query, "&") {
		name, value, ok := strings.Cut(param, "=")
		if !ok {
			return Magnet{}, fmt.Errorf("%w: parameter %q has no value", ErrMagnet, param)
		}
		switch name {
		case "tr":
			addr, err := parseTrackerParam(value)
			if err != nil {
				return Magnet{}, err
			}
			// Trackers are deduplicated by endpoint key: two hints for one
			// endpoint are one tracker, not two chances to be believed.
			if seen[addr.ID] {
				return Magnet{}, fmt.Errorf("%w: duplicate tracker %v", ErrMagnet, addr.ID.Short())
			}
			seen[addr.ID] = true
			if len(m.Trackers) == MaxMagnetTrackers {
				return Magnet{}, fmt.Errorf("%w: more than %d trackers", ErrMagnet, MaxMagnetTrackers)
			}
			m.Trackers = append(m.Trackers, addr)
		case "dn":
			if m.DisplayName != "" {
				return Magnet{}, fmt.Errorf("%w: repeated display name", ErrMagnet)
			}
			name, err := url.QueryUnescape(value)
			if err != nil {
				return Magnet{}, fmt.Errorf("%w: display name: %v", ErrMagnet, err)
			}
			if err := validDisplayName(name); err != nil {
				return Magnet{}, err
			}
			m.DisplayName = name
		default:
			return Magnet{}, fmt.Errorf("%w: unknown parameter %q", ErrMagnet, name)
		}
	}
	return m, nil
}

// parseMagnetHash decodes the canonical lowercase base32 manifest hash. Hex is
// rejected so that one torrent has one magnet.
func parseMagnetHash(s string) (blobs.Hash, error) {
	if s == "" {
		return blobs.Hash{}, fmt.Errorf("%w: missing manifest hash", ErrMagnet)
	}
	if s != strings.ToLower(s) {
		return blobs.Hash{}, fmt.Errorf("%w: manifest hash must be lowercase base32", ErrMagnet)
	}
	b, err := magnetBase32.DecodeString(strings.ToUpper(s))
	if err != nil {
		return blobs.Hash{}, fmt.Errorf("%w: manifest hash: %v", ErrMagnet, err)
	}
	if len(b) != blobs.HashSize {
		return blobs.Hash{}, fmt.Errorf("%w: manifest hash is %d bytes, want %d", ErrMagnet, len(b), blobs.HashSize)
	}
	return blobs.HashFromBytes([blobs.HashSize]byte(b)), nil
}

func parseTrackerParam(value string) (netaddr.EndpointAddr, error) {
	b, err := magnetBase64.DecodeString(value)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("%w: tracker: %v", ErrMagnet, err)
	}
	return decodeEndpointAddr(b)
}

func validDisplayName(name string) error {
	switch {
	case len(name) > MaxDisplayNameLength:
		return fmt.Errorf("%w: display name longer than %d bytes", ErrMagnet, MaxDisplayNameLength)
	case !utf8.ValidString(name):
		return fmt.Errorf("%w: display name is not valid UTF-8", ErrMagnet)
	case strings.ContainsAny(name, "\x00\n\r"):
		return fmt.Errorf("%w: display name contains a control character", ErrMagnet)
	}
	return nil
}

// encodeEndpointAddr returns the canonical binary form of addr:
//
//	u8        version
//	[32]byte  endpoint id
//	u8        transport address count
//	  u16     length
//	  []byte  netaddr.TransportAddr text form
//
// EndpointAddr keeps its addresses sorted and deduplicated, so this encoding
// is canonical for a given address set.
func encodeEndpointAddr(addr netaddr.EndpointAddr) []byte {
	addrs := addr.Addrs()
	if len(addrs) > 255 {
		addrs = addrs[:255]
	}
	id := addr.ID.Bytes()
	b := make([]byte, 0, 1+len(id)+1+len(addrs)*32)
	b = append(b, addrVersion)
	b = append(b, id[:]...)
	b = append(b, uint8(len(addrs)))
	for _, a := range addrs {
		s := a.String()
		b = append(b, byte(len(s)>>8), byte(len(s)))
		b = append(b, s...)
	}
	return b
}

// decodeEndpointAddr reverses encodeEndpointAddr. Trailing bytes are rejected.
func decodeEndpointAddr(b []byte) (netaddr.EndpointAddr, error) {
	fail := func(format string, args ...any) (netaddr.EndpointAddr, error) {
		return netaddr.EndpointAddr{}, fmt.Errorf("%w: tracker: "+format, append([]any{ErrMagnet}, args...)...)
	}
	if len(b) < 1+key.PublicKeySize+1 {
		return fail("truncated address")
	}
	if b[0] != addrVersion {
		return fail("unknown address version %d", b[0])
	}
	id, err := key.EndpointIDFromSlice(b[1 : 1+key.PublicKeySize])
	if err != nil {
		return fail("%v", err)
	}
	rest := b[1+key.PublicKeySize:]
	count := int(rest[0])
	rest = rest[1:]
	addrs := make([]netaddr.TransportAddr, 0, count)
	for range count {
		if len(rest) < 2 {
			return fail("truncated address list")
		}
		n := int(rest[0])<<8 | int(rest[1])
		rest = rest[2:]
		if len(rest) < n {
			return fail("truncated address list")
		}
		a, err := netaddr.ParseTransportAddr(string(rest[:n]))
		if err != nil {
			return fail("%v", err)
		}
		rest = rest[n:]
		addrs = append(addrs, a)
	}
	if len(rest) != 0 {
		return fail("%d trailing bytes", len(rest))
	}
	return netaddr.NewEndpointAddr(id, addrs...), nil
}
