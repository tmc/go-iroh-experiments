package sigstoreiroh

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// Signature algorithm identifiers from the signed-note spec. Algorithm
// [AlgEd25519] is a plain note signature over the checkpoint text;
// [AlgCosignature] is a timestamped cosignature/v1 signature.
const (
	AlgEd25519     = 0x01
	AlgCosignature = 0x04
)

// cosignatureLen is the length of a cosignature/v1 signature: an 8-byte
// big-endian POSIX timestamp followed by an Ed25519 signature.
const cosignatureLen = 8 + ed25519.SignatureSize

// ErrNotCosignature reports a note signature that is not a well-formed
// cosignature/v1 signature.
var ErrNotCosignature = errors.New("sigstoreiroh: not a cosignature/v1 signature")

// A Cosignature is one witness statement about a checkpoint: as of Time,
// the largest consistent tree the witness had observed for the log was the
// one the checkpoint names.
type Cosignature struct {
	Name string    // witness key name
	Hash uint32    // note key hash
	Time time.Time // cosignature timestamp
}

// cosignedMessage returns the message a cosignature/v1 signature covers:
// the fixed header line, the timestamp line, and the whole checkpoint text.
func cosignedMessage(text []byte, sec int64) []byte {
	msg := make([]byte, 0, 32+len(text))
	msg = append(msg, "cosignature/v1\ntime "...)
	msg = strconv.AppendInt(msg, sec, 10)
	msg = append(msg, '\n')
	return append(msg, text...)
}

// keyHash returns the note key hash of a key with the given name,
// algorithm, and public key material.
func keyHash(name string, alg byte, key []byte) uint32 {
	h := sha256.New()
	io.WriteString(h, name+"\n")
	h.Write([]byte{alg})
	h.Write(key)
	return binary.BigEndian.Uint32(h.Sum(nil))
}

// splitKey splits an encoded key "<name>+<hash>+<base64>" into its parts,
// without checking the declared hash: a signer key names the hash of its
// public key, not of the private material it carries.
func splitKey(key string) (name string, hash uint32, alg byte, material []byte, err error) {
	malformed := fmt.Errorf("sigstoreiroh: malformed key %q", key)
	name, rest, ok := strings.Cut(key, "+")
	if !ok {
		return "", 0, 0, nil, malformed
	}
	hex, b64, ok := strings.Cut(rest, "+")
	if !ok || len(hex) != 8 {
		return "", 0, 0, nil, malformed
	}
	declared, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return "", 0, 0, nil, malformed
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil || len(raw) < 1 {
		return "", 0, 0, nil, malformed
	}
	return name, uint32(declared), raw[0], raw[1:], nil
}

// parseKey splits a verifier key and checks that the declared hash matches
// the key material.
func parseKey(vkey string) (name string, alg byte, key []byte, err error) {
	name, declared, alg, key, err := splitKey(vkey)
	if err != nil {
		return "", 0, nil, err
	}
	if got := keyHash(name, alg, key); got != declared {
		return "", 0, nil, fmt.Errorf("sigstoreiroh: verifier key %q declares hash %08x, key material hashes to %08x", name, declared, got)
	}
	return name, alg, key, nil
}

// NewVerifier returns a [note.Verifier] for an encoded verifier key,
// accepting both plain Ed25519 note keys (algorithm 1) and cosignature/v1
// keys (algorithm 4). A cosignature verifier reconstructs the cosignature
// signed message from the timestamp the signature carries, so an ordinary
// [note.Open] over a checkpoint verifies witness cosignatures unchanged.
func NewVerifier(vkey string) (note.Verifier, error) {
	name, alg, key, err := parseKey(vkey)
	if err != nil {
		return nil, err
	}
	switch alg {
	case AlgEd25519:
		return note.NewVerifier(vkey)
	case AlgCosignature:
		if len(key) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("sigstoreiroh: cosignature key %q is %d bytes, want %d", name, len(key), ed25519.PublicKeySize)
		}
		return cosignatureVerifier{name: name, hash: keyHash(name, alg, key), key: ed25519.PublicKey(key)}, nil
	}
	return nil, fmt.Errorf("sigstoreiroh: verifier key %q uses unsupported algorithm %d", name, alg)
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
	if len(sig) != cosignatureLen {
		return false
	}
	sec := int64(binary.BigEndian.Uint64(sig))
	if sec < 0 {
		return false
	}
	return ed25519.Verify(v.key, cosignedMessage(msg, sec), sig[8:])
}

// A Cosigner signs checkpoints with a C2SP cosignature/v1 signature. It
// implements [note.Signer], so [note.Sign] appends its cosignature to a
// checkpoint note like any other signature.
type Cosigner struct {
	name string
	hash uint32
	key  ed25519.PrivateKey

	// Now returns the cosignature timestamp. A nil Now uses [time.Now].
	Now func() time.Time
}

// NewCosigner returns a cosigner for an encoded signer key of the form
// "PRIVATE+KEY+<name>+<hash>+<base64>" with algorithm [AlgCosignature],
// as [GenerateCosignerKey] produces.
func NewCosigner(skey string) (*Cosigner, error) {
	rest, ok := strings.CutPrefix(skey, "PRIVATE+KEY+")
	if !ok {
		return nil, errors.New("sigstoreiroh: malformed cosigner key")
	}
	name, declared, alg, seed, err := splitKey(rest)
	if err != nil {
		return nil, err
	}
	if alg != AlgCosignature {
		return nil, fmt.Errorf("sigstoreiroh: cosigner key %q uses algorithm %d, want %d", name, alg, AlgCosignature)
	}
	if len(seed) != ed25519.SeedSize {
		return nil, fmt.Errorf("sigstoreiroh: cosigner key %q is %d bytes, want %d", name, len(seed), ed25519.SeedSize)
	}
	key := ed25519.NewKeyFromSeed(seed)
	hash := keyHash(name, AlgCosignature, key.Public().(ed25519.PublicKey))
	if hash != declared {
		return nil, fmt.Errorf("sigstoreiroh: cosigner key %q declares hash %08x, its public key hashes to %08x", name, declared, hash)
	}
	return &Cosigner{name: name, hash: hash, key: key}, nil
}

// GenerateCosignerKey generates a cosigner key pair named name, returning
// the encoded signer and verifier keys. The verifier key is the form
// witnesses publish, and [NewVerifier] accepts it.
func GenerateCosignerKey(rand io.Reader, name string) (skey, vkey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand)
	if err != nil {
		return "", "", fmt.Errorf("sigstoreiroh: generate cosigner key: %w", err)
	}
	hash := keyHash(name, AlgCosignature, pub)
	enc := func(material []byte) string {
		return fmt.Sprintf("%s+%08x+%s", name, hash, base64.StdEncoding.EncodeToString(append([]byte{AlgCosignature}, material...)))
	}
	return "PRIVATE+KEY+" + enc(priv.Seed()), enc(pub), nil
}

func (c *Cosigner) Name() string    { return c.name }
func (c *Cosigner) KeyHash() uint32 { return c.hash }

// Sign returns a cosignature/v1 signature over msg: the timestamp followed
// by an Ed25519 signature of the cosigned message.
func (c *Cosigner) Sign(msg []byte) ([]byte, error) {
	now := time.Now
	if c.Now != nil {
		now = c.Now
	}
	sec := now().Unix()
	if sec < 0 {
		return nil, fmt.Errorf("sigstoreiroh: cosignature timestamp %d is before the epoch", sec)
	}
	sig := binary.BigEndian.AppendUint64(nil, uint64(sec))
	return append(sig, ed25519.Sign(c.key, cosignedMessage(msg, sec))...), nil
}

// Verifier returns a verifier for the cosigner's public key.
func (c *Cosigner) Verifier() note.Verifier {
	return cosignatureVerifier{name: c.name, hash: c.hash, key: c.key.Public().(ed25519.PublicKey)}
}

// Cosignatures returns the cosignature/v1 statements a signed checkpoint
// carries from the given verifiers, in the order the verifiers are listed.
// A verifier that did not cosign, or whose signature is not a cosignature,
// is skipped; a signature that fails to verify is an error.
func Cosignatures(msg []byte, verifiers []note.Verifier) ([]Cosignature, error) {
	n, err := note.Open(msg, note.VerifierList(verifiers...))
	if unverified, ok := errors.AsType[*note.UnverifiedNoteError](err); ok {
		// The note parsed but none of these keys signed it, which is a
		// count of zero cosignatures, not a malformed note.
		n, err = unverified.Note, nil
	}
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: open checkpoint: %w", err)
	}
	return cosignaturesOf(n, verifiers)
}

// cosignaturesOf reads the cosignature statements an already-verified note
// carries from the given verifiers.
func cosignaturesOf(n *note.Note, verifiers []note.Verifier) ([]Cosignature, error) {
	byKey := make(map[nameHash]note.Signature, len(n.Sigs))
	for _, sig := range n.Sigs {
		byKey[nameHash{sig.Name, sig.Hash}] = sig
	}
	var out []Cosignature
	for _, v := range verifiers {
		sig, ok := byKey[nameHash{v.Name(), v.KeyHash()}]
		if !ok {
			continue
		}
		t, err := cosignatureTime(sig)
		if errors.Is(err, ErrNotCosignature) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, Cosignature{Name: sig.Name, Hash: sig.Hash, Time: t})
	}
	return out, nil
}

// nameHash identifies a note key.
type nameHash struct {
	name string
	hash uint32
}

// cosignatureTime returns the timestamp carried by a verified cosignature.
func cosignatureTime(sig note.Signature) (time.Time, error) {
	raw, err := base64.StdEncoding.DecodeString(sig.Base64)
	if err != nil {
		return time.Time{}, fmt.Errorf("sigstoreiroh: decode signature by %q: %w", sig.Name, err)
	}
	if len(raw) != 4+cosignatureLen {
		return time.Time{}, fmt.Errorf("%w: %q signature is %d bytes", ErrNotCosignature, sig.Name, len(raw))
	}
	return time.Unix(int64(binary.BigEndian.Uint64(raw[4:])), 0).UTC(), nil
}
