package notaryiroh

import (
	"bytes"
	"crypto/sha256"
	"debug/macho"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// codeDirectory builds a CodeDirectory blob in the cs_blobs.h layout,
// version 0x20200, carrying identifier and team.
func codeDirectory(identifier, team string, hashType byte) []byte {
	const header = 52 // through teamOffset
	identOffset := header
	teamOffset := identOffset + len(identifier) + 1
	body := append([]byte(identifier), 0)
	if team != "" {
		body = append(body, team...)
		body = append(body, 0)
	} else {
		teamOffset = 0
	}
	cd := make([]byte, header)
	be := binary.BigEndian
	be.PutUint32(cd[0:], codeDirectoryMagic)
	be.PutUint32(cd[4:], uint32(header+len(body)))
	be.PutUint32(cd[8:], 0x20200)
	be.PutUint32(cd[20:], uint32(identOffset))
	cd[36] = 32 // hashSize
	cd[37] = hashType
	cd[39] = 12 // pageSize
	be.PutUint32(cd[48:], uint32(teamOffset))
	return append(cd, body...)
}

// superBlob wraps code directories in an embedded signature superblob,
// assigning slot 0 to the first and alternate slots to the rest.
func superBlob(cds ...[]byte) []byte {
	be := binary.BigEndian
	head := 12 + 8*len(cds)
	sig := make([]byte, head)
	off := head
	for i, cd := range cds {
		slot := uint32(slotCodeDirectory)
		if i > 0 {
			slot = slotAlternateFirst + uint32(i) - 1
		}
		be.PutUint32(sig[12+8*i:], slot)
		be.PutUint32(sig[12+8*i+4:], uint32(off))
		off += len(cd)
	}
	for _, cd := range cds {
		sig = append(sig, cd...)
	}
	be.PutUint32(sig[0:], superBlobMagic)
	be.PutUint32(sig[4:], uint32(len(sig)))
	be.PutUint32(sig[8:], uint32(len(cds)))
	return sig
}

// machoHeader builds a 64-bit Mach-O header with ncmds load commands
// occupying sizeofcmds bytes.
func machoHeader(ncmds, sizeofcmds uint32) []byte {
	f := make([]byte, 32)
	le := binary.LittleEndian
	le.PutUint32(f[0:], macho.Magic64)
	le.PutUint32(f[4:], uint32(macho.CpuArm64))
	le.PutUint32(f[12:], uint32(macho.TypeExec))
	le.PutUint32(f[16:], ncmds)
	le.PutUint32(f[20:], sizeofcmds)
	return f
}

// machoWithSignature builds a minimal 64-bit Mach-O whose only load command
// is LC_CODE_SIGNATURE pointing at sig.
func machoWithSignature(sig []byte) []byte {
	const cmdSize = 16
	f := append(machoHeader(1, cmdSize), make([]byte, cmdSize)...)
	le := binary.LittleEndian
	le.PutUint32(f[32:], loadCmdCodeSignature)
	le.PutUint32(f[36:], cmdSize)
	le.PutUint32(f[40:], uint32(len(f)))
	le.PutUint32(f[44:], uint32(len(sig)))
	return append(f, sig...)
}

func TestReadIdentity(t *testing.T) {
	sha1CD := codeDirectory("com.example.old", "TEAM1234", 1)
	sha256CD := codeDirectory("com.example.tool", "TEAM1234", 2)
	plain := []byte("not a mach-o at all\n")

	tests := []struct {
		name string
		file []byte
		want Identity
	}{{
		name: "one code directory",
		file: machoWithSignature(superBlob(sha256CD)),
		want: Identity{CDHash: sha256.Sum256(sha256CD), Identifier: "com.example.tool", TeamID: "TEAM1234", Format: FormatMachO},
	}, {
		name: "alternate sha256 directory wins",
		file: machoWithSignature(superBlob(sha1CD, sha256CD)),
		want: Identity{CDHash: sha256.Sum256(sha256CD), Identifier: "com.example.tool", TeamID: "TEAM1234", Format: FormatMachO},
	}, {
		name: "no team id",
		file: machoWithSignature(superBlob(codeDirectory("com.example.solo", "", 2))),
		want: Identity{CDHash: sha256.Sum256(codeDirectory("com.example.solo", "", 2)), Identifier: "com.example.solo", Format: FormatMachO},
	}, {
		name: "plain file falls back to sha256",
		file: plain,
		want: Identity{CDHash: sha256.Sum256(plain), Format: FormatSHA256},
	}, {
		name: "unsigned mach-o falls back to sha256",
		file: machoHeader(0, 0),
		want: Identity{CDHash: sha256.Sum256(machoHeader(0, 0)), Format: FormatSHA256},
	}}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadIdentity(bytes.NewReader(tt.file), int64(len(tt.file)))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Errorf("ReadIdentity() = %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestReadIdentityMalformed(t *testing.T) {
	sig := superBlob(codeDirectory("com.example.tool", "TEAM1234", 2))
	tests := []struct {
		name string
		sig  []byte
	}{
		{"not a superblob", bytes.Repeat([]byte{0xaa}, 64)},
		{"superblob without a code directory", superBlob()},
		{"truncated index", sig[:14]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			file := machoWithSignature(tt.sig)
			if _, err := ReadIdentity(bytes.NewReader(file), int64(len(file))); err == nil {
				t.Error("ReadIdentity() succeeded, want error")
			}
		})
	}
}

// TestReadIdentityRealBinary reads /bin/ls and compares the cdhash,
// identifier, and team ID against codesign, the reference implementation.
func TestReadIdentityRealBinary(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("no Apple-signed binaries")
	}
	codesign, err := exec.LookPath("codesign")
	if err != nil {
		t.Skip("codesign not on PATH")
	}
	f, err := os.Open("/bin/ls")
	if err != nil {
		t.Skip(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ReadIdentity(f, info.Size())
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(codesign, "-dvvv", "/bin/ls").CombinedOutput()
	if err != nil {
		t.Skipf("codesign -dvvv /bin/ls: %v", err)
	}
	want := codesignFields(string(out))
	if got.Format != FormatMachO {
		t.Fatalf("format = %q, want %q", got.Format, FormatMachO)
	}
	// codesign prints the full CodeDirectory hash as CandidateCDHashFull
	// and its 20-byte truncation as CDHash.
	full := hex.EncodeToString(got.CDHash[:])
	if v, ok := want["CandidateCDHashFull sha256"]; ok && v != full {
		t.Errorf("cdhash = %s, codesign says %s", full, v)
	}
	if v, ok := want["CDHash"]; ok && v != full[:len(v)] {
		t.Errorf("cdhash = %s, codesign CDHash is %s", full, v)
	}
	if v := want["Identifier"]; v != got.Identifier {
		t.Errorf("identifier = %q, codesign says %q", got.Identifier, v)
	}
	team := want["TeamIdentifier"]
	if team == "not set" {
		team = ""
	}
	if team != got.TeamID {
		t.Errorf("team id = %q, codesign says %q", got.TeamID, team)
	}
}

// codesignFields parses the "key=value" and "key=value" lines codesign
// -dvvv writes to stderr.
func codesignFields(out string) map[string]string {
	fields := make(map[string]string)
	for line := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			fields[k] = v
		}
	}
	return fields
}
