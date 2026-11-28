package sumdbiroh

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

// Defaults for the public Go checksum database (sum.golang.org).
const (
	DefaultOrigin      = "go.sum database tree"
	DefaultSumDBName   = "sum.golang.org"
	DefaultVerifierKey = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"
	DefaultUpstream    = "https://sum.golang.org"

	// TileHeight is the tile height used by sum.golang.org (256 entries per tile).
	TileHeight = 8

	tileWidth = 1 << TileHeight
)

// Sentinel errors returned by Mirror and Gateway operations.
var (
	// ErrNoCheckpoint reports a mirror that has not yet accepted a signed tree head.
	ErrNoCheckpoint = errors.New("sumdbiroh: no checkpoint")

	// ErrNotFound reports a tile, record, or module version not present in the mirror.
	ErrNotFound = errors.New("sumdbiroh: not found")

	// ErrRollback reports a checkpoint whose tree size is smaller than the mirror's head.
	ErrRollback = errors.New("sumdbiroh: checkpoint rollback")

	// ErrEquivocation reports conflicting signed tree heads (split view).
	ErrEquivocation = errors.New("sumdbiroh: checkpoint equivocation")
)

// EquivocationError records two signed checkpoints that cannot belong to the
// same append-only transparency log: either two different root hashes at the
// same tree size, or a larger tree whose consistency proof does not contain
// the earlier tree as a prefix.
type EquivocationError struct {
	OldSize int64
	OldHash tlog.Hash
	NewSize int64
	NewHash tlog.Hash
	First   []byte
	Second  []byte
	Cause   error
}

func (e *EquivocationError) Error() string {
	if e.Cause != nil {
		return fmt.Sprintf("sumdbiroh: checkpoint equivocation (size %d -> %d): %v", e.OldSize, e.NewSize, e.Cause)
	}
	return fmt.Sprintf("sumdbiroh: checkpoint equivocation at size %d: %x != %x", e.OldSize, e.OldHash[:8], e.NewHash[:8])
}

func (e *EquivocationError) Unwrap() error {
	return ErrEquivocation
}

// Checkpoint is a verified Go checksum database tree head parsed from a
// signed note.
type Checkpoint struct {
	Origin string
	Tree   tlog.Tree
}

// ParseCheckpoint verifies the signature on msg using v and parses the
// three-line sumdb checkpoint body (origin, tree size, base64 root hash).
// If wantOrigin is non-empty, the checkpoint's origin line must match it.
func ParseCheckpoint(msg []byte, v note.Verifier, wantOrigin string) (Checkpoint, error) {
	if v == nil {
		return Checkpoint{}, errors.New("sumdbiroh: nil verifier")
	}
	n, err := note.Open(msg, note.VerifierList(v))
	if err != nil {
		return Checkpoint{}, fmt.Errorf("sumdbiroh: verify checkpoint note: %w", err)
	}
	cp, err := parseCheckpointText(n.Text)
	if err != nil {
		return Checkpoint{}, err
	}
	if wantOrigin != "" && cp.Origin != wantOrigin {
		return Checkpoint{}, fmt.Errorf("sumdbiroh: checkpoint origin %q, want %q", cp.Origin, wantOrigin)
	}
	return cp, nil
}

// parseCheckpointText parses the unsigned checkpoint note text.
func parseCheckpointText(text string) (Checkpoint, error) {
	lines := strings.Split(text, "\n")
	if len(lines) < 4 || lines[3] != "" {
		return Checkpoint{}, errors.New("sumdbiroh: malformed checkpoint text")
	}
	origin := lines[0]
	if origin == "" {
		return Checkpoint{}, errors.New("sumdbiroh: empty checkpoint origin")
	}
	size, err := strconv.ParseInt(lines[1], 10, 64)
	if err != nil || size < 0 {
		return Checkpoint{}, fmt.Errorf("sumdbiroh: invalid checkpoint size %q", lines[1])
	}
	hashBytes, err := base64.StdEncoding.DecodeString(lines[2])
	if err != nil || len(hashBytes) != tlog.HashSize {
		return Checkpoint{}, errors.New("sumdbiroh: invalid checkpoint root hash")
	}
	var h tlog.Hash
	copy(h[:], hashBytes)
	return Checkpoint{
		Origin: origin,
		Tree:   tlog.Tree{N: size, Hash: h},
	}, nil
}

// FormatCheckpoint formats a Checkpoint as unsigned note text.
func FormatCheckpoint(origin string, tree tlog.Tree) string {
	return fmt.Sprintf("%s\n%d\n%s\n", origin, tree.N, base64.StdEncoding.EncodeToString(tree.Hash[:]))
}

// DefaultVerifier returns the note.Verifier for sum.golang.org.
func DefaultVerifier() note.Verifier {
	v, err := note.NewVerifier(DefaultVerifierKey)
	if err != nil {
		panic("sumdbiroh: invalid built-in verifier key: " + err.Error())
	}
	return v
}

// ParseDataTile splits a sumdb data tile into its individual records.
// In the Go checksum database format, records in a data tile are separated by
// blank lines ("\n\n"), with each record terminated by a newline.
func ParseDataTile(data []byte) ([][]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var records [][]byte
	for len(data) > 0 {
		i := bytes.Index(data, []byte("\n\n"))
		if i < 0 {
			records = append(records, bytes.Clone(data))
			break
		}
		records = append(records, bytes.Clone(data[:i+1]))
		data = data[i+2:]
	}
	return records, nil
}

// FormatDataTile joins records into a sumdb data tile.
func FormatDataTile(records [][]byte) []byte {
	var buf bytes.Buffer
	for i, rec := range records {
		if i > 0 {
			buf.WriteByte('\n')
		}
		buf.Write(rec)
		if len(rec) == 0 || rec[len(rec)-1] != '\n' {
			buf.WriteByte('\n')
		}
	}
	return buf.Bytes()
}

// ParseRecordModule extracts the module path and version from the first line
// of a sumdb record (format: "<module> <version> <hash>\n...").
func ParseRecordModule(rec []byte) (path, version string, ok bool) {
	line, _, _ := bytes.Cut(rec, []byte("\n"))
	fields := strings.Fields(string(line))
	if len(fields) < 3 {
		return "", "", false
	}
	return fields[0], fields[1], true
}
