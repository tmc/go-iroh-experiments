package goproxyiroh

import (
	"errors"
	"fmt"

	"github.com/tmc/go-iroh/blobs"
)

// A File names one of the three files that make up a module version. The
// values are the positions of the file hashes in a Bundle.
type File int

const (
	Info File = iota // the .info metadata
	Mod              // the go.mod file
	Zip              // the module zip
)

// String returns the file's extension in the GOPROXY protocol.
func (f File) String() string {
	switch f {
	case Info:
		return ".info"
	case Mod:
		return ".mod"
	case Zip:
		return ".zip"
	}
	return fmt.Sprintf("File(%d)", int(f))
}

// contentType returns the media type an upstream proxy serves the file with.
func (f File) contentType() string {
	if f == Info {
		return "application/json"
	}
	if f == Zip {
		return "application/zip"
	}
	return "text/plain; charset=UTF-8"
}

// Files holds the three files of one module version, byte for byte as an
// upstream proxy serves them.
type Files struct {
	Info []byte // the .info JSON metadata
	Mod  []byte // the go.mod file
	Zip  []byte // the module zip
}

// File returns the named file, or nil if it is absent.
func (f Files) File(which File) []byte {
	switch which {
	case Info:
		return f.Info
	case Mod:
		return f.Mod
	case Zip:
		return f.Zip
	}
	return nil
}

// A Bundle names the three files of one module version by blob hash. It is
// stored as an iroh hash sequence blob of exactly three hashes, and the
// hash of that blob is the unit of announcement and index lookup.
type Bundle struct {
	Info blobs.Hash
	Mod  blobs.Hash
	Zip  blobs.Hash
}

// bundleLen is the length of a bundle blob: three concatenated hashes.
const bundleLen = 3 * blobs.HashSize

// ErrBundleArity reports a hash sequence that is not a bundle of three
// files.
var ErrBundleArity = errors.New("goproxyiroh: bundle is not three hashes")

// Bytes returns the hash sequence encoding of b, the content of the bundle
// blob.
func (b Bundle) Bytes() []byte {
	return blobs.NewHashSequence([]blobs.Hash{b.Info, b.Mod, b.Zip}).Bytes()
}

// Hash returns the blob hash of the named file.
func (b Bundle) Hash(which File) blobs.Hash {
	switch which {
	case Info:
		return b.Info
	case Mod:
		return b.Mod
	case Zip:
		return b.Zip
	}
	return blobs.Hash{}
}

// ParseBundle decodes the content of a bundle blob. It returns
// ErrBundleArity for a hash sequence that does not hold exactly three
// hashes.
func ParseBundle(data []byte) (Bundle, error) {
	seq, err := blobs.ParseHashSequence(data)
	if err != nil {
		return Bundle{}, fmt.Errorf("goproxyiroh: parse bundle: %w", err)
	}
	if seq.Len() != 3 {
		return Bundle{}, fmt.Errorf("%w: got %d", ErrBundleArity, seq.Len())
	}
	hashes := seq.Hashes()
	return Bundle{Info: hashes[Info], Mod: hashes[Mod], Zip: hashes[Zip]}, nil
}
