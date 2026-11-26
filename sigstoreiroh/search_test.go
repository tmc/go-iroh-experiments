package sigstoreiroh

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"testing"

	"github.com/tmc/go-iroh/blobs"
)

func TestEntryKeys(t *testing.T) {
	digest := sha256.Sum256([]byte("artifact"))
	key := sha256.Sum256([]byte("public key DER"))
	tests := []struct {
		name  string
		entry string
		want  []SearchKey
	}{
		{
			name: "hashedrekord digest",
			entry: fmt.Sprintf(`{"apiVersion":"0.0.2","kind":"hashedrekord","spec":{"hashedRekordV002":`+
				`{"data":{"algorithm":"SHA2_256","digest":%q}}}}`, base64.StdEncoding.EncodeToString(digest[:])),
			want: []SearchKey{{Kind: KindDigest, Value: digest[:]}},
		},
		{
			name: "public key",
			entry: fmt.Sprintf(`{"kind":"hashedrekord","spec":{"hashedRekordV002":{"signature":`+
				`{"verifier":{"publicKey":{"rawBytes":%q}}}}}}`, base64.StdEncoding.EncodeToString([]byte("public key DER"))),
			want: []SearchKey{{Kind: KindKey, Value: key[:]}},
		},
		{
			name:  "dsse payload hash",
			entry: fmt.Sprintf(`{"kind":"dsse","spec":{"dsseV002":{"payloadHash":{"algorithm":"SHA2_256","digest":%q}}}}`, base64.StdEncoding.EncodeToString(digest[:])),
			want:  []SearchKey{{Kind: KindDigest, Value: digest[:]}},
		},
		{name: "not json", entry: "not an entry"},
		{name: "no searchable fields", entry: `{"kind":"hashedrekord","spec":{}}`},
		{name: "unsupported algorithm", entry: `{"kind":"hashedrekord","spec":{"hashedRekordV002":{"data":{"algorithm":"SHA2_512","digest":"AA=="}}}}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := EntryKeys([]byte(tt.entry))
			if len(got) != len(tt.want) {
				t.Fatalf("EntryKeys returned %d keys, want %d: %+v", len(got), len(tt.want), got)
			}
			for i := range got {
				if got[i].Key() != tt.want[i].Key() {
					t.Errorf("key %d = %+v, want %+v", i, got[i], tt.want[i])
				}
			}
		})
	}
}

func TestBucketLookup(t *testing.T) {
	var b buckets = make(buckets)
	keyA := SearchKey{Kind: KindDigest, Value: []byte("a")}.Key()
	keyB := SearchKey{Kind: KindDigest, Value: []byte("b")}.Key()
	b.add(7, []SearchKey{{Kind: KindDigest, Value: []byte("a")}})
	b.add(3, []SearchKey{{Kind: KindDigest, Value: []byte("a")}})
	b.add(3, []SearchKey{{Kind: KindDigest, Value: []byte("a")}}) // a duplicate must collapse
	data := sortedBucket(b[bucketOf(keyA)])
	if got, want := lookupBucket(data, keyA), []int64{3, 7}; !slices.Equal(got, want) {
		t.Errorf("lookupBucket = %v, want %v", got, want)
	}
	if got := lookupBucket(data, keyB); got != nil {
		t.Errorf("lookupBucket for an absent key = %v, want nil", got)
	}
	// The bucket blob is a function of its contents, whatever order the
	// records arrived in.
	var reverse buckets = make(buckets)
	reverse.add(3, []SearchKey{{Kind: KindDigest, Value: []byte("a")}})
	reverse.add(7, []SearchKey{{Kind: KindDigest, Value: []byte("a")}})
	if string(sortedBucket(reverse[bucketOf(keyA)])) != string(data) {
		t.Error("bucket blob depends on insertion order")
	}
}

// TestSearch checks the derived index end to end: an artifact digest
// resolves to the entry that carries it, with an inclusion proof, and an
// absent digest yields a negative answer stamped with the manifest it was
// read under.
func TestSearch(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	l.add(t, 300)
	m := newTestMirror(t, log)
	status := ingest(t, ctx, m, l)

	for _, index := range []int64{0, 42, 299} {
		result, err := m.Search(ctx, DigestKey(testDigestBytes(index)))
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Hits) != 1 || result.Hits[0].Index != index {
			t.Fatalf("search for entry %d = %+v, want one hit at %d", index, result.Hits, index)
		}
		var entry struct{ Kind string }
		if err := json.Unmarshal(result.Hits[0].Entry, &entry); err != nil {
			t.Fatal(err)
		}
		if entry.Kind != "hashedrekord" {
			t.Errorf("hit entry kind = %q", entry.Kind)
		}
	}

	absent := DigestKey(sha256.New().Sum(nil))
	result, err := m.Search(ctx, absent)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Hits) != 0 {
		t.Fatalf("search for an absent digest returned %d hits", len(result.Hits))
	}
	if result.Manifest != status.Manifest || result.Size != status.Size {
		t.Fatalf("negative answer names manifest %v size %d, head is %v size %d",
			result.Manifest, result.Size, status.Manifest, status.Size)
	}
	if result.Manifest == (blobs.Hash{}) {
		t.Error("negative answer carries no manifest root")
	}
}

// TestSearchAcrossGrowth checks that entries indexed under an earlier
// checkpoint stay findable after the tree grows.
func TestSearchAcrossGrowth(t *testing.T) {
	ctx := context.Background()
	l, log := newTestLog(t)
	m := newTestMirror(t, log)
	l.add(t, 10)
	ingest(t, ctx, m, l)
	l.add(t, 300)
	ingest(t, ctx, m, l)
	for _, index := range []int64{0, 9, 10, 309} {
		result, err := m.Search(ctx, DigestKey(testDigestBytes(index)))
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Hits) != 1 || result.Hits[0].Index != index {
			t.Fatalf("search for entry %d = %+v", index, result.Hits)
		}
	}
}
