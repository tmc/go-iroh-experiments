package torrentiroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"unicode/utf8"

	"github.com/tmc/go-iroh/blobs"
)

// ManifestVersion is the only manifest encoding version this package accepts.
const ManifestVersion = 1

// Piece size bounds. A piece size is a power of two in this range.
const (
	MinPieceSize     = 1 << 18 // 256 KiB
	MaxPieceSize     = 1 << 24 // 16 MiB
	DefaultPieceSize = 1 << 22 // 4 MiB
)

// Structural manifest limits. They bound the work a peer can make a client do
// before any allocation proportional to the claimed content.
const (
	MaxManifestFiles  = 100_000
	MaxManifestPieces = 4_000_000
	MaxManifestBytes  = 16 << 20
	MaxPathLength     = 4096
)

// File modes a manifest may carry. Anything else is rejected: this package
// never reproduces ownership, set-ID bits, or other filesystem metadata.
const (
	ModeRegular    = 0o644
	ModeExecutable = 0o755
)

// ErrManifest reports a manifest that is malformed, noncanonical, or
// internally inconsistent.
var ErrManifest = errors.New("torrentiroh: invalid manifest")

// A File is one file in a manifest.
//
// Pieces holds the raw-blob hash of each piece in offset order. Every piece
// but the last is exactly the manifest's PieceSize bytes; the last holds the
// remainder. A zero-length file has no pieces and [blobs.EmptyHash] as Hash.
type File struct {
	Path   string     // slash-separated relative path, io/fs.ValidPath
	Mode   uint16     // ModeRegular or ModeExecutable
	Size   uint64     // complete file length
	Hash   blobs.Hash // BLAKE3 of the complete file
	Pieces []blobs.Hash
}

// A Manifest names every file of a torrent and the pieces it is assembled
// from. Its canonical encoding hashes to the torrent ID; see [Manifest.ID].
//
// The zero Manifest is not usable. Build one with [NewManifest] or
// [ParseManifest].
type Manifest struct {
	PieceSize      uint32     // power of two in [MinPieceSize, MaxPieceSize]
	CollectionRoot blobs.Hash // blobs.Collection root over the files
	TotalSize      uint64     // sum of file sizes
	Files          []File     // sorted bytewise by Path, no duplicates
}

// NewManifest returns the manifest for files at pieceSize, deriving TotalSize
// and CollectionRoot, and validates it. Files need not be sorted on input.
func NewManifest(pieceSize uint32, files []File) (Manifest, error) {
	m := Manifest{PieceSize: pieceSize, Files: sortedFiles(files)}
	for _, f := range m.Files {
		m.TotalSize += f.Size
	}
	m.CollectionRoot = collectionOf(m.Files).Root()
	if err := m.validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// sortedFiles returns files ordered bytewise by path. Input order and any
// filesystem metadata other than path, mode, and content are irrelevant to the
// manifest, so two publishers of the same tree produce the same torrent ID.
func sortedFiles(files []File) []File {
	out := make([]File, len(files))
	copy(out, files)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].Path < out[j-1].Path; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// collectionOf returns the iroh collection naming each file by path. This is
// the single-provider compatibility view of a torrent.
func collectionOf(files []File) blobs.Collection {
	entries := make([]blobs.CollectionEntry, len(files))
	for i, f := range files {
		entries[i] = blobs.CollectionEntry{Name: f.Path, Hash: f.Hash}
	}
	return blobs.NewCollection(entries)
}

// Collection returns the iroh collection derived from m's files.
func (m Manifest) Collection() blobs.Collection { return collectionOf(m.Files) }

// PieceCount returns the total number of pieces in m, which is the length of a
// peer's availability bitfield.
func (m Manifest) PieceCount() int {
	n := 0
	for _, f := range m.Files {
		n += len(f.Pieces)
	}
	return n
}

// A PieceRef locates one piece within a manifest.
type PieceRef struct {
	File   int        // index into Manifest.Files
	Index  int        // index into File.Pieces
	Hash   blobs.Hash // raw-blob hash of the piece
	Offset uint64     // byte offset of the piece within its file
	Length uint64     // piece length; PieceSize except for a final piece
}

// Pieces returns every piece of m in manifest order. Bit i of a peer's
// availability bitfield describes Pieces()[i].
func (m Manifest) Pieces() []PieceRef {
	refs := make([]PieceRef, 0, m.PieceCount())
	for fi, f := range m.Files {
		for pi, h := range f.Pieces {
			off := uint64(pi) * uint64(m.PieceSize)
			length := uint64(m.PieceSize)
			if rest := f.Size - off; rest < length {
				length = rest
			}
			refs = append(refs, PieceRef{File: fi, Index: pi, Hash: h, Offset: off, Length: length})
		}
	}
	return refs
}

// ID returns the torrent ID: the BLAKE3 hash of the canonical manifest bytes,
// which is also the hash of the manifest blob. A manifest that does not
// validate has no ID, so ID panics only on a Manifest built by hand with
// inconsistent fields; use [Manifest.MarshalBinary] to get an error instead.
func (m Manifest) ID() (blobs.Hash, error) {
	data, err := m.MarshalBinary()
	if err != nil {
		return blobs.Hash{}, err
	}
	return blobs.NewHash(data), nil
}

// MarshalBinary returns the canonical manifest encoding. It validates m first:
// there is exactly one encoding of a valid manifest and no encoding of an
// invalid one.
//
// The encoding is big-endian and fully explicit:
//
//	u8            version
//	u32           piece size
//	[32]byte      collection root
//	u64           total size
//	u32           file count
//	  u16         path length
//	  []byte      path
//	  u16         mode
//	  u64         size
//	  [32]byte    file hash
//	  u32         piece count
//	  [32]byte    piece hash, repeated
func (m Manifest) MarshalBinary() ([]byte, error) {
	if err := m.validate(); err != nil {
		return nil, err
	}
	size := 1 + 4 + 32 + 8 + 4
	for _, f := range m.Files {
		size += 2 + len(f.Path) + 2 + 8 + 32 + 4 + 32*len(f.Pieces)
	}
	b := make([]byte, 0, size)
	b = append(b, ManifestVersion)
	b = binary.BigEndian.AppendUint32(b, m.PieceSize)
	b = append(b, m.CollectionRoot[:]...)
	b = binary.BigEndian.AppendUint64(b, m.TotalSize)
	b = binary.BigEndian.AppendUint32(b, uint32(len(m.Files)))
	for _, f := range m.Files {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f.Path)))
		b = append(b, f.Path...)
		b = binary.BigEndian.AppendUint16(b, f.Mode)
		b = binary.BigEndian.AppendUint64(b, f.Size)
		b = append(b, f.Hash[:]...)
		b = binary.BigEndian.AppendUint32(b, uint32(len(f.Pieces)))
		for _, p := range f.Pieces {
			b = append(b, p[:]...)
		}
	}
	if len(b) > MaxManifestBytes {
		return nil, fmt.Errorf("%w: %d encoded bytes exceeds limit %d", ErrManifest, len(b), MaxManifestBytes)
	}
	return b, nil
}

// ParseManifest decodes and validates canonical manifest bytes. It rejects the
// manifest before allocating anything proportional to the claimed content when
// a declared count exceeds a structural limit, and it rejects trailing bytes:
// re-encoding a parsed manifest reproduces its input exactly.
func ParseManifest(data []byte) (Manifest, error) {
	if len(data) > MaxManifestBytes {
		return Manifest{}, fmt.Errorf("%w: %d bytes exceeds limit %d", ErrManifest, len(data), MaxManifestBytes)
	}
	d := decoder{b: data}
	version := d.u8()
	if d.err == nil && version != ManifestVersion {
		return Manifest{}, fmt.Errorf("%w: unknown version %d", ErrManifest, version)
	}
	var m Manifest
	m.PieceSize = d.u32()
	m.CollectionRoot = d.hash()
	m.TotalSize = d.u64()
	fileCount := d.u32()
	if d.err != nil {
		return Manifest{}, d.err
	}
	if fileCount > MaxManifestFiles {
		return Manifest{}, fmt.Errorf("%w: %d files exceeds limit %d", ErrManifest, fileCount, MaxManifestFiles)
	}
	m.Files = make([]File, 0, fileCount)
	totalPieces := 0
	for range fileCount {
		var f File
		pathLen := d.u16()
		if d.err != nil {
			return Manifest{}, d.err
		}
		if pathLen > MaxPathLength {
			return Manifest{}, fmt.Errorf("%w: path length %d exceeds limit %d", ErrManifest, pathLen, MaxPathLength)
		}
		f.Path = string(d.bytes(int(pathLen)))
		f.Mode = d.u16()
		f.Size = d.u64()
		f.Hash = d.hash()
		pieceCount := d.u32()
		if d.err != nil {
			return Manifest{}, d.err
		}
		totalPieces += int(pieceCount)
		if totalPieces > MaxManifestPieces {
			return Manifest{}, fmt.Errorf("%w: piece count exceeds limit %d", ErrManifest, MaxManifestPieces)
		}
		// A declared piece count must fit the bytes that remain, or a short
		// manifest would allocate a huge slice before failing.
		if int(pieceCount)*blobs.HashSize > d.remaining() {
			return Manifest{}, fmt.Errorf("%w: truncated piece list", ErrManifest)
		}
		f.Pieces = make([]blobs.Hash, pieceCount)
		for i := range f.Pieces {
			f.Pieces[i] = d.hash()
		}
		if d.err != nil {
			return Manifest{}, d.err
		}
		m.Files = append(m.Files, f)
	}
	if d.err != nil {
		return Manifest{}, d.err
	}
	if d.remaining() != 0 {
		return Manifest{}, fmt.Errorf("%w: %d trailing bytes", ErrManifest, d.remaining())
	}
	if err := m.validate(); err != nil {
		return Manifest{}, err
	}
	return m, nil
}

// validate reports whether m is internally consistent. Every derived quantity
// is recomputed rather than trusted: piece counts and lengths from file sizes,
// the total size from the files, and the collection root from the file hashes.
func (m Manifest) validate() error {
	if m.PieceSize < MinPieceSize || m.PieceSize > MaxPieceSize {
		return fmt.Errorf("%w: piece size %d out of range [%d, %d]", ErrManifest, m.PieceSize, MinPieceSize, MaxPieceSize)
	}
	if m.PieceSize&(m.PieceSize-1) != 0 {
		return fmt.Errorf("%w: piece size %d is not a power of two", ErrManifest, m.PieceSize)
	}
	if len(m.Files) > MaxManifestFiles {
		return fmt.Errorf("%w: %d files exceeds limit %d", ErrManifest, len(m.Files), MaxManifestFiles)
	}
	var total uint64
	pieces := 0
	for i, f := range m.Files {
		if err := validPath(f.Path); err != nil {
			return err
		}
		if i > 0 && m.Files[i-1].Path >= f.Path {
			return fmt.Errorf("%w: files not sorted or duplicated at %q", ErrManifest, f.Path)
		}
		if f.Mode != ModeRegular && f.Mode != ModeExecutable {
			return fmt.Errorf("%w: file %q has mode 0%o, want 0%o or 0%o", ErrManifest, f.Path, f.Mode, ModeRegular, ModeExecutable)
		}
		want := pieceCount(f.Size, uint64(m.PieceSize))
		if len(f.Pieces) != want {
			return fmt.Errorf("%w: file %q has %d pieces, want %d for %d bytes", ErrManifest, f.Path, len(f.Pieces), want, f.Size)
		}
		if f.Size == 0 && f.Hash != blobs.EmptyHash {
			return fmt.Errorf("%w: empty file %q does not have the empty hash", ErrManifest, f.Path)
		}
		if f.Size != 0 && f.Hash == blobs.EmptyHash {
			return fmt.Errorf("%w: file %q has the empty hash but %d bytes", ErrManifest, f.Path, f.Size)
		}
		// A single-piece file is its own piece, so the two hashes must agree;
		// otherwise a manifest could name a file whose pieces assemble into
		// different bytes than the file hash it advertises.
		if len(f.Pieces) == 1 && f.Pieces[0] != f.Hash {
			return fmt.Errorf("%w: file %q has one piece that is not the file hash", ErrManifest, f.Path)
		}
		total += f.Size
		if total < f.Size {
			return fmt.Errorf("%w: total size overflows", ErrManifest)
		}
		pieces += len(f.Pieces)
		if pieces > MaxManifestPieces {
			return fmt.Errorf("%w: piece count exceeds limit %d", ErrManifest, MaxManifestPieces)
		}
	}
	if total != m.TotalSize {
		return fmt.Errorf("%w: total size %d, want %d", ErrManifest, m.TotalSize, total)
	}
	if root := collectionOf(m.Files).Root(); root != m.CollectionRoot {
		return fmt.Errorf("%w: collection root %v, want %v", ErrManifest, m.CollectionRoot, root)
	}
	return nil
}

// pieceCount returns the number of pieces a file of size bytes has.
func pieceCount(size, pieceSize uint64) int {
	if size == 0 {
		return 0
	}
	return int((size + pieceSize - 1) / pieceSize)
}

// validPath reports whether p may name a file in a manifest. The rules are the
// ones materialization can honor safely on any host: a relative slash-
// separated path with no empty, "." or ".." element, valid UTF-8, and no NUL.
func validPath(p string) error {
	switch {
	case p == "":
		return fmt.Errorf("%w: empty path", ErrManifest)
	case len(p) > MaxPathLength:
		return fmt.Errorf("%w: path %q longer than %d bytes", ErrManifest, p, MaxPathLength)
	case !utf8.ValidString(p):
		return fmt.Errorf("%w: path is not valid UTF-8", ErrManifest)
	case strings.ContainsRune(p, 0):
		return fmt.Errorf("%w: path %q contains NUL", ErrManifest, p)
	case strings.ContainsRune(p, '\\'):
		return fmt.Errorf("%w: path %q contains a backslash", ErrManifest, p)
	case !fs.ValidPath(p):
		return fmt.Errorf("%w: path %q is not a valid slash-separated relative path", ErrManifest, p)
	case p == ".":
		return fmt.Errorf("%w: path %q names no file", ErrManifest, p)
	}
	return nil
}

// decoder reads big-endian fields, latching the first error so a caller can
// decode a run of fields and check once.
type decoder struct {
	b   []byte
	i   int
	err error
}

func (d *decoder) remaining() int { return len(d.b) - d.i }

func (d *decoder) bytes(n int) []byte {
	if d.err != nil {
		return nil
	}
	if d.remaining() < n {
		d.err = fmt.Errorf("%w: truncated after %d bytes", ErrManifest, d.i)
		return nil
	}
	v := d.b[d.i : d.i+n]
	d.i += n
	return v
}

func (d *decoder) u8() uint8 {
	b := d.bytes(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (d *decoder) u16() uint16 {
	b := d.bytes(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (d *decoder) u32() uint32 {
	b := d.bytes(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (d *decoder) u64() uint64 {
	b := d.bytes(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (d *decoder) hash() blobs.Hash {
	b := d.bytes(blobs.HashSize)
	if b == nil {
		return blobs.Hash{}
	}
	return blobs.HashFromBytes([blobs.HashSize]byte(b))
}
