package timeiroh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"time"

	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// CosignatureAlg is the signed-note signature algorithm identifier for
// C2SP cosignature/v1 signatures (https://c2sp.org/tlog-cosignature). A
// cosignature is an 8-byte big-endian POSIX timestamp followed by an
// Ed25519 signature over the cosigned message.
const CosignatureAlg = 0x04

// cosignatureSize is the size of a cosignature/v1 signature.
const cosignatureSize = 8 + ed25519.SignatureSize

var (
	// ErrNotCosignature reports a note signature that is not a
	// well-formed cosignature/v1 signature.
	ErrNotCosignature = errors.New("timeiroh: not a cosignature/v1 signature")

	// ErrThreshold reports fewer verifying witness statements than the
	// K the caller requires.
	ErrThreshold = errors.New("timeiroh: not enough witness timestamps")

	// ErrStale reports a checkpoint older than a freshness limit.
	ErrStale = errors.New("timeiroh: checkpoint is stale")
)

// timeNow is the clock [Age] and [Fresh] compare witness timestamps
// against. Tests replace it.
var timeNow = time.Now

// A Cosignature is one witness statement about a signed note: as of Time,
// the witness had seen the note text and was willing to vouch for it.
type Cosignature struct {
	Witness key.EndpointID
	Time    time.Time
}

// KeyName returns the signed-note key name a witness cosigns under. It is
// derived from the witness endpoint id so that a verifier needs nothing
// but the id to reconstruct the note verifier key.
func KeyName(id key.EndpointID) string { return "timeiroh/" + id.String() }

// VerifierKey returns the encoded cosignature/v1 note verifier key for a
// witness, the form a witness publishes.
func VerifierKey(id key.EndpointID) string {
	pub := id.PublicKey().Bytes()
	name := KeyName(id)
	material := append([]byte{CosignatureAlg}, pub[:]...)
	return fmt.Sprintf("%s+%08x+%s", name, keyHash(name, material), base64.StdEncoding.EncodeToString(material))
}

// keyHash returns the signed-note key hash of key material, which is the
// algorithm byte followed by the public key.
func keyHash(name string, material []byte) uint32 {
	h := sha256.New()
	io.WriteString(h, name+"\n")
	h.Write(material)
	return binary.BigEndian.Uint32(h.Sum(nil))
}

// cosignedMessage returns the message a cosignature/v1 signature covers:
// the fixed header line, the timestamp line, and the whole note text.
func cosignedMessage(text []byte, sec int64) []byte {
	msg := make([]byte, 0, 32+len(text))
	msg = append(msg, "cosignature/v1\ntime "...)
	msg = strconv.AppendInt(msg, sec, 10)
	msg = append(msg, '\n')
	return append(msg, text...)
}

// NewVerifier returns a [note.Verifier] for a witness. The verifier
// reconstructs the cosigned message from the timestamp each signature
// carries, so an ordinary [note.Open] verifies witness cosignatures
// unchanged and the verifier can be used as a tlogiroh policy witness.
func NewVerifier(id key.EndpointID) (note.Verifier, error) {
	if id.IsZero() {
		return nil, errors.New("timeiroh: zero witness key")
	}
	name := KeyName(id)
	pub := id.PublicKey().Bytes()
	return cosignatureVerifier{
		name: name,
		hash: keyHash(name, append([]byte{CosignatureAlg}, pub[:]...)),
		key:  id.PublicKey().Ed25519(),
	}, nil
}

// cosignatureVerifier verifies C2SP cosignature/v1 note signatures.
type cosignatureVerifier struct {
	name string
	hash uint32
	key  ed25519.PublicKey
}

func (v cosignatureVerifier) Name() string    { return v.name }
func (v cosignatureVerifier) KeyHash() uint32 { return v.hash }

func (v cosignatureVerifier) Verify(msg, sig []byte) bool {
	if len(sig) != cosignatureSize {
		return false
	}
	sec := int64(binary.BigEndian.Uint64(sig))
	if sec < 0 {
		return false
	}
	return ed25519.Verify(v.key, cosignedMessage(msg, sec), sig[8:])
}

// A cosigner signs notes with a cosignature/v1 signature. It implements
// [note.Signer], so [note.Sign] appends its cosignature to a note like any
// other signature.
type cosigner struct {
	name  string
	hash  uint32
	key   ed25519.PrivateKey
	clock func() time.Time
}

func (c *cosigner) Name() string    { return c.name }
func (c *cosigner) KeyHash() uint32 { return c.hash }

func (c *cosigner) Sign(msg []byte) ([]byte, error) {
	sec := c.clock().Unix()
	if sec < 0 {
		return nil, fmt.Errorf("timeiroh: cosignature time %d is before the epoch", sec)
	}
	sig := binary.BigEndian.AppendUint64(nil, uint64(sec))
	return append(sig, ed25519.Sign(c.key, cosignedMessage(msg, sec))...), nil
}

// Cosignatures returns the cosignature/v1 statements a signed note carries
// from the given witnesses, ordered as witnesses are. A witness that did
// not cosign is skipped; a signature that does not verify, or that is not
// a cosignature, is an error.
func Cosignatures(msg []byte, witnesses []key.EndpointID) ([]Cosignature, error) {
	verifiers := make([]note.Verifier, 0, len(witnesses))
	byName := make(map[string]key.EndpointID, len(witnesses))
	for _, id := range witnesses {
		v, err := NewVerifier(id)
		if err != nil {
			return nil, err
		}
		verifiers = append(verifiers, v)
		byName[v.Name()] = id
	}
	n, err := note.Open(msg, note.VerifierList(verifiers...))
	if _, ok := errors.AsType[*note.UnverifiedNoteError](err); ok {
		return nil, nil // no witness in the set cosigned
	}
	if err != nil {
		return nil, fmt.Errorf("timeiroh: open cosigned note: %w", err)
	}
	byWitness := make(map[key.EndpointID]time.Time, len(n.Sigs))
	for _, sig := range n.Sigs {
		id, ok := byName[sig.Name]
		if !ok {
			continue
		}
		t, err := cosignatureTime(sig)
		if err != nil {
			return nil, err
		}
		byWitness[id] = t
	}
	out := make([]Cosignature, 0, len(byWitness))
	for _, id := range witnesses {
		if t, ok := byWitness[id]; ok {
			out = append(out, Cosignature{Witness: id, Time: t})
		}
	}
	return out, nil
}

// cosignatureTime returns the timestamp carried by a verified cosignature.
// The note signature is the 4-byte key hash followed by the signature.
func cosignatureTime(sig note.Signature) (time.Time, error) {
	raw, err := base64.StdEncoding.DecodeString(sig.Base64)
	if err != nil {
		return time.Time{}, fmt.Errorf("timeiroh: decode signature by %q: %w", sig.Name, err)
	}
	if len(raw) != 4+cosignatureSize {
		return time.Time{}, fmt.Errorf("%w: signature by %q is %d bytes, want %d", ErrNotCosignature, sig.Name, len(raw), 4+cosignatureSize)
	}
	return time.Unix(int64(binary.BigEndian.Uint64(raw[4:])), 0).UTC(), nil
}

// Age returns how old a cosigned note is as of the k-th newest witness
// timestamp it carries: the strongest age bound that holds even if k-1
// witnesses lie about the time being later than it is. It returns
// ErrThreshold when fewer than k witnesses cosigned.
func Age(msg []byte, witnesses []key.EndpointID, k int) (time.Duration, error) {
	return ageAt(msg, witnesses, k, timeNow())
}

// ageAt is the regeneratable core of Age, with the verifier's clock
// supplied.
func ageAt(msg []byte, witnesses []key.EndpointID, k int, at time.Time) (time.Duration, error) {
	if k < 1 {
		return 0, fmt.Errorf("timeiroh: witness threshold %d must be at least 1", k)
	}
	cosignatures, err := Cosignatures(msg, witnesses)
	if err != nil {
		return 0, err
	}
	if len(cosignatures) < k {
		return 0, fmt.Errorf("%w: %d of %d witnesses cosigned, need %d", ErrThreshold, len(cosignatures), len(witnesses), k)
	}
	times := make([]time.Time, len(cosignatures))
	for i, c := range cosignatures {
		times[i] = c.Time
	}
	slices.SortFunc(times, func(a, b time.Time) int { return b.Compare(a) }) // newest first
	return at.Sub(times[k-1]), nil
}

// Fresh returns the check a log client runs before accepting a checkpoint:
// the note must carry cosignatures from at least k of the witnesses, and
// the k-th newest of them must be no older than maxAge. It returns
// ErrStale for a checkpoint past the limit and ErrThreshold for one with
// too few cosignatures.
//
// A witness whose clock runs ahead makes a checkpoint look fresher than it
// is. That is the same trust the K-of-N threshold already places in the
// witness set, not a separate one.
func Fresh(witnesses []key.EndpointID, k int, maxAge time.Duration) func(msg []byte) error {
	ids := slices.Clone(witnesses)
	return func(msg []byte) error {
		age, err := ageAt(msg, ids, k, timeNow())
		if err != nil {
			return err
		}
		if age > maxAge {
			return fmt.Errorf("%w: witnessed %v ago, limit %v", ErrStale, age.Round(time.Second), maxAge)
		}
		return nil
	}
}
