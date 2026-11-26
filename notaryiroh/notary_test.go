package notaryiroh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestBlobScanner(t *testing.T) {
	file := machoWithSignature(superBlob(codeDirectory("com.example.tool", "TEAM1234", 2)))
	id, err := ReadIdentity(bytes.NewReader(file), int64(len(file)))
	if err != nil {
		t.Fatal(err)
	}
	sub, err := NewSubmission(id, [32]byte{1}, testKey(t, 1))
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		scanner BlobScanner
		data    []byte
		allow   bool
		reason  string
	}{
		{"clean", BlobScanner{}, file, true, "scanned"},
		{"too large", BlobScanner{MaxSize: 4}, file, false, "limit is 4"},
		{"denied", BlobScanner{Deny: map[[32]byte]bool{sha256.Sum256(file): true}}, file, false, "denylist"},
		{"another file", BlobScanner{}, []byte("something else"), false, "submission claims"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allow, reason := tt.scanner.Scan(context.Background(), sub, tt.data)
			if allow != tt.allow || !strings.Contains(reason, tt.reason) {
				t.Errorf("Scan() = %v, %q, want %v with %q", allow, reason, tt.allow, tt.reason)
			}
		})
	}
}

func TestReadDenylist(t *testing.T) {
	want := sha256.Sum256([]byte("bad"))
	text := "# a comment\n\n" + hex.EncodeToString(want[:]) + "\n"
	deny, err := ReadDenylist(strings.NewReader(text))
	if err != nil {
		t.Fatal(err)
	}
	if len(deny) != 1 || !deny[want] {
		t.Fatalf("ReadDenylist() = %v, want just %x", deny, want)
	}
	if _, err := ReadDenylist(strings.NewReader("not a hash\n")); err == nil {
		t.Error("ReadDenylist() accepted a line that is not a hex sha256")
	}
}
