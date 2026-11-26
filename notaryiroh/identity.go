package notaryiroh

import (
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"runtime"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/postcard"
)

// Identity formats reported by [ReadIdentity].
const (
	FormatMachO  = "macho-codesign" // cdhash read from a Mach-O CodeDirectory
	FormatSHA256 = "sha256"         // cdhash is the SHA-256 of the whole file
)

// An Identity names what a signature, a submission, and a ticket are about:
// the code directory hash of a file, plus the identifier and team it was
// signed under when those are known.
type Identity struct {
	CDHash     [32]byte
	Identifier string // bundle or binary identifier, "" if unknown
	TeamID     string // team identifier from the CodeDirectory, "" if unknown
	Format     string // FormatMachO or FormatSHA256
}

// String returns the identity in the shape codesign -dvvv reports it.
func (id Identity) String() string {
	s := fmt.Sprintf("cdhash=%x format=%s", id.CDHash, id.Format)
	if id.Identifier != "" {
		s += " identifier=" + id.Identifier
	}
	if id.TeamID != "" {
		s += " team=" + id.TeamID
	}
	return s
}

// ReadIdentity computes the identity of the size-byte file read through r.
//
// For a Mach-O carrying an LC_CODE_SIGNATURE load command the cdhash is the
// SHA-256 of the CodeDirectory blob, as Apple computes it, so a real
// Apple-signed binary yields its real cdhash; the identifier and team ID
// come from the same blob. Every other file hashes as FormatSHA256: the
// cdhash is the SHA-256 of the file itself.
func ReadIdentity(r io.ReaderAt, size int64) (Identity, error) {
	switch id, err := readMachOIdentity(r, size); {
	case err == nil:
		return id, nil
	case errors.Is(err, errNotSigned):
		// Not a signed Mach-O: fall through to hashing the file.
	default:
		return Identity{}, err
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(r, 0, size)); err != nil {
		return Identity{}, fmt.Errorf("notaryiroh: hash file: %w", err)
	}
	var id Identity
	copy(id.CDHash[:], h.Sum(nil))
	id.Format = FormatSHA256
	return id, nil
}

// A Signature is a developer's detached signature over an identity, written
// beside the signed file as <name>.sig. It stands in for Apple's CMS
// signature, which this package reads but never creates.
type Signature struct {
	Developer  [32]byte
	CDHash     [32]byte
	Identifier string
	Sig        [64]byte
}

// Sign returns k's signature over the cdhash and identifier of id.
func Sign(id Identity, k key.SecretKey) (Signature, error) {
	s := Signature{Developer: k.Public().Bytes(), CDHash: id.CDHash, Identifier: id.Identifier}
	msg, err := s.signed()
	if err != nil {
		return Signature{}, err
	}
	s.Sig = k.Sign(msg).Bytes()
	return s, nil
}

// Verify reports whether the signature verifies under its own developer key
// and covers id.
func (s Signature) Verify(id Identity) error {
	if s.CDHash != id.CDHash {
		return fmt.Errorf("notaryiroh: signature covers cdhash %x, file is %x", s.CDHash, id.CDHash)
	}
	if s.Identifier != id.Identifier {
		return fmt.Errorf("notaryiroh: signature covers identifier %q, file is %q", s.Identifier, id.Identifier)
	}
	msg, err := s.signed()
	if err != nil {
		return err
	}
	return verifySig(s.Developer, msg, s.Sig)
}

// MarshalBinary encodes the signature in postcard format.
func (s Signature) MarshalBinary() ([]byte, error) {
	data, err := postcard.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("notaryiroh: encode signature: %w", err)
	}
	return data, nil
}

// UnmarshalBinary decodes a signature encoded by [Signature.MarshalBinary].
func (s *Signature) UnmarshalBinary(data []byte) error {
	if err := postcard.Unmarshal(data, s); err != nil {
		return fmt.Errorf("notaryiroh: decode signature: %w", err)
	}
	return nil
}

// signed returns the bytes covered by the signature: the encoding with the
// signature field zeroed.
func (s Signature) signed() ([]byte, error) {
	s.Sig = [64]byte{}
	return s.MarshalBinary()
}

// errNotSigned reports a file that is not a Mach-O or that carries no
// LC_CODE_SIGNATURE load command.
var errNotSigned = errors.New("no embedded code signature")

// Apple code signing constants, from cs_blobs.h.
const (
	loadCmdCodeSignature = 0x1d       // LC_CODE_SIGNATURE
	superBlobMagic       = 0xfade0cc0 // CSMAGIC_EMBEDDED_SIGNATURE
	codeDirectoryMagic   = 0xfade0c02 // CSMAGIC_CODEDIRECTORY
	slotCodeDirectory    = 0          // CSSLOT_CODEDIRECTORY
	slotAlternateFirst   = 0x1000     // CSSLOT_ALTERNATE_CODEDIRECTORIES
	slotAlternateLast    = 0x1005     // CSSLOT_ALTERNATE_CODEDIRECTORY_LIMIT
	hashTypeSHA256       = 2          // CS_HASHTYPE_SHA256

	// CodeDirectory field offsets and the versions that introduce them.
	cdVersionOffset = 8
	cdIdentOffset   = 20
	cdHashTypeByte  = 37
	cdTeamOffset    = 48
	cdVersionTeam   = 0x20200
)

// readMachOIdentity reads the cdhash, identifier, and team ID from the
// embedded code signature of a Mach-O. It returns errNotSigned when r is
// not a Mach-O or carries no signature.
func readMachOIdentity(r io.ReaderAt, size int64) (Identity, error) {
	f, base, err := machoSlice(r, size)
	if err != nil {
		return Identity{}, err
	}
	defer f.Close()
	off, length, err := codeSignatureExtent(f)
	if err != nil {
		return Identity{}, err
	}
	sig := make([]byte, length)
	if _, err := r.ReadAt(sig, base+off); err != nil {
		return Identity{}, fmt.Errorf("notaryiroh: read code signature: %w", err)
	}
	cd, err := bestCodeDirectory(sig)
	if err != nil {
		return Identity{}, err
	}
	id := Identity{CDHash: sha256.Sum256(cd), Format: FormatMachO}
	if id.Identifier, err = cdString(cd, cdIdentOffset); err != nil {
		return Identity{}, fmt.Errorf("notaryiroh: code directory identifier: %w", err)
	}
	if binary.BigEndian.Uint32(cd[cdVersionOffset:]) >= cdVersionTeam {
		if id.TeamID, err = cdString(cd, cdTeamOffset); err != nil {
			return Identity{}, fmt.Errorf("notaryiroh: code directory team id: %w", err)
		}
	}
	return id, nil
}

// machoSlice opens the Mach-O in r, returning it and the offset of its
// slice within r. For a universal binary it prefers the slice matching the
// running architecture, because that is the slice codesign reports by
// default; failing that it takes the first.
func machoSlice(r io.ReaderAt, size int64) (*macho.File, int64, error) {
	if fat, err := macho.NewFatFile(r); err == nil {
		defer fat.Close()
		if len(fat.Arches) == 0 {
			return nil, 0, errNotSigned
		}
		arch := fat.Arches[0]
		for _, a := range fat.Arches {
			if a.Cpu == nativeCPU() {
				arch = a
				break
			}
		}
		f, err := macho.NewFile(io.NewSectionReader(r, int64(arch.Offset), int64(arch.Size)))
		if err != nil {
			return nil, 0, errNotSigned
		}
		return f, int64(arch.Offset), nil
	}
	f, err := macho.NewFile(io.NewSectionReader(r, 0, size))
	if err != nil {
		return nil, 0, errNotSigned
	}
	return f, 0, nil
}

// nativeCPU returns the Mach-O CPU type of the running architecture, or 0
// when it is not one this package knows.
func nativeCPU() macho.Cpu {
	switch runtime.GOARCH {
	case "arm64":
		return macho.CpuArm64
	case "amd64":
		return macho.CpuAmd64
	case "386":
		return macho.Cpu386
	case "arm":
		return macho.CpuArm
	}
	return 0
}

// codeSignatureExtent returns the offset and length of the embedded code
// signature within f's slice. debug/macho does not model
// LC_CODE_SIGNATURE, so the raw linkedit_data_command is parsed here.
func codeSignatureExtent(f *macho.File) (off, length int64, err error) {
	for _, load := range f.Loads {
		raw, ok := load.(macho.LoadBytes)
		if !ok {
			continue
		}
		b := raw.Raw()
		if len(b) < 16 || f.ByteOrder.Uint32(b) != loadCmdCodeSignature {
			continue
		}
		off, length := int64(f.ByteOrder.Uint32(b[8:])), int64(f.ByteOrder.Uint32(b[12:]))
		if length == 0 {
			return 0, 0, errNotSigned
		}
		return off, length, nil
	}
	return 0, 0, errNotSigned
}

// bestCodeDirectory returns the CodeDirectory blob of the embedded
// signature superblob that Apple would hash: the SHA-256 one when the
// binary carries several, else the primary slot.
func bestCodeDirectory(sig []byte) ([]byte, error) {
	if len(sig) < 12 || binary.BigEndian.Uint32(sig) != superBlobMagic {
		return nil, errors.New("notaryiroh: code signature is not an embedded signature superblob")
	}
	length := binary.BigEndian.Uint32(sig[4:])
	if int(length) > len(sig) || length < 12 {
		return nil, fmt.Errorf("notaryiroh: superblob length %d exceeds %d bytes of signature", length, len(sig))
	}
	sig = sig[:length]
	count := binary.BigEndian.Uint32(sig[8:])
	if 12+8*uint64(count) > uint64(len(sig)) {
		return nil, fmt.Errorf("notaryiroh: superblob index of %d entries does not fit", count)
	}
	var best []byte
	for i := range count {
		index := sig[12+8*i:]
		slot := binary.BigEndian.Uint32(index)
		off := binary.BigEndian.Uint32(index[4:])
		if slot != slotCodeDirectory && (slot < slotAlternateFirst || slot > slotAlternateLast) {
			continue
		}
		blob, err := superBlobAt(sig, off)
		if err != nil {
			return nil, err
		}
		if binary.BigEndian.Uint32(blob) != codeDirectoryMagic || len(blob) <= cdHashTypeByte {
			continue
		}
		if best == nil || blob[cdHashTypeByte] == hashTypeSHA256 {
			best = blob
		}
	}
	if best == nil {
		return nil, errors.New("notaryiroh: code signature has no code directory")
	}
	return best, nil
}

// superBlobAt returns the blob at off within a superblob.
func superBlobAt(sig []byte, off uint32) ([]byte, error) {
	if uint64(off)+8 > uint64(len(sig)) {
		return nil, fmt.Errorf("notaryiroh: superblob entry at offset %d is out of range", off)
	}
	length := binary.BigEndian.Uint32(sig[off+4:])
	if length < 8 || uint64(off)+uint64(length) > uint64(len(sig)) {
		return nil, fmt.Errorf("notaryiroh: superblob entry at offset %d has length %d", off, length)
	}
	return sig[off : uint64(off)+uint64(length)], nil
}

// cdString reads the NUL-terminated string a CodeDirectory field at
// fieldOffset points to. A zero offset means the field is absent.
func cdString(cd []byte, fieldOffset int) (string, error) {
	if len(cd) < fieldOffset+4 {
		return "", nil
	}
	off := binary.BigEndian.Uint32(cd[fieldOffset:])
	if off == 0 {
		return "", nil
	}
	if uint64(off) >= uint64(len(cd)) {
		return "", fmt.Errorf("offset %d is outside the %d-byte code directory", off, len(cd))
	}
	s := cd[off:]
	for i, c := range s {
		if c == 0 {
			return string(s[:i]), nil
		}
	}
	return "", errors.New("unterminated string")
}
