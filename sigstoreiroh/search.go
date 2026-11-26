package sigstoreiroh

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"golang.org/x/mod/sumdb/tlog"
	"lukechampine.com/blake3"
)

// Search key kinds. A key commits to its kind, so a digest that happens to
// equal a certificate hash does not collide with it.
const (
	KindDigest  = "sha256"  // artifact or payload digest
	KindCert    = "cert"    // SHA-256 of a signing certificate, DER
	KindKey     = "pubkey"  // SHA-256 of a signing public key, DER
	KindSubject = "subject" // certificate subject alternative name
	KindIssuer  = "issuer"  // Fulcio OIDC issuer
)

// A SearchKey is one searchable value extracted from a log entry.
type SearchKey struct {
	Kind  string
	Value []byte
}

// Key returns the index key of the searchable value: BLAKE3 over the kind,
// a separating zero byte, and the value.
func (k SearchKey) Key() [32]byte {
	h := blake3.New(32, nil)
	h.Write([]byte(k.Kind))
	h.Write([]byte{0})
	h.Write(k.Value)
	return [32]byte(h.Sum(nil))
}

// DigestKey returns the index key of an artifact digest.
func DigestKey(digest []byte) [32]byte {
	return SearchKey{Kind: KindDigest, Value: digest}.Key()
}

// bucketOf returns the bucket a key is filed in: its first 16 bits.
func bucketOf(key [32]byte) int { return int(binary.BigEndian.Uint16(key[:2])) }

// entry is the part of a Rekor v2 log entry the search index reads. The
// spec object holds exactly one versioned variant ("hashedRekordV002",
// "dsseV002"), so it is decoded as a map of one generic shape.
type entry struct {
	Kind string               `json:"kind"`
	Spec map[string]entrySpec `json:"spec"`
}

type entrySpec struct {
	Data        *digest     `json:"data"`
	PayloadHash *digest     `json:"payloadHash"`
	Signature   *signature  `json:"signature"`
	Signatures  []signature `json:"signatures"`
}

type digest struct {
	Algorithm string `json:"algorithm"`
	Digest    string `json:"digest"`
}

type signature struct {
	Verifier *verifier `json:"verifier"`
}

type verifier struct {
	PublicKey       *rawBytes `json:"publicKey"`
	X509Certificate *rawBytes `json:"x509Certificate"`
}

type rawBytes struct {
	RawBytes string `json:"rawBytes"`
}

// oidFulcioIssuer is the Fulcio OIDC issuer certificate extension
// (1.3.6.1.4.1.57264.1.8), whose value is a DER UTF8String. The legacy
// 1.3.6.1.4.1.57264.1.1 extension holds the issuer as a bare string.
var (
	oidFulcioIssuer       = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 8}
	oidFulcioIssuerLegacy = asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 57264, 1, 1}
)

// EntryKeys returns the searchable values of one log entry: the artifact or
// payload digest, the SHA-256 of each signing certificate and public key,
// and each certificate's subject alternative names and OIDC issuer. An
// entry that is not a recognized Rekor entry has no keys, which is how a
// log of opaque records indexes to nothing rather than to an error.
func EntryKeys(data []byte) []SearchKey {
	var e entry
	if err := json.Unmarshal(data, &e); err != nil {
		return nil
	}
	var keys []SearchKey
	add := func(k SearchKey) {
		if len(k.Value) > 0 {
			keys = append(keys, k)
		}
	}
	for _, spec := range e.Spec {
		for _, d := range []*digest{spec.Data, spec.PayloadHash} {
			if d != nil && (d.Algorithm == "" || d.Algorithm == "SHA2_256") {
				add(SearchKey{Kind: KindDigest, Value: decodeBase64(d.Digest)})
			}
		}
		sigs := spec.Signatures
		if spec.Signature != nil {
			sigs = append(slices.Clone(sigs), *spec.Signature)
		}
		for _, sig := range sigs {
			if sig.Verifier == nil {
				continue
			}
			if pk := sig.Verifier.PublicKey; pk != nil {
				if der := decodeBase64(pk.RawBytes); len(der) > 0 {
					sum := sha256.Sum256(der)
					add(SearchKey{Kind: KindKey, Value: sum[:]})
				}
			}
			if c := sig.Verifier.X509Certificate; c != nil {
				if der := decodeBase64(c.RawBytes); len(der) > 0 {
					sum := sha256.Sum256(der)
					add(SearchKey{Kind: KindCert, Value: sum[:]})
					for _, k := range certificateKeys(der) {
						add(k)
					}
				}
			}
		}
	}
	slices.SortFunc(keys, func(a, b SearchKey) int {
		ka, kb := a.Key(), b.Key()
		return slices.Compare(ka[:], kb[:])
	})
	return slices.CompactFunc(keys, func(a, b SearchKey) bool { return a.Key() == b.Key() })
}

// certificateKeys returns the subject and issuer keys of a DER certificate.
func certificateKeys(der []byte) []SearchKey {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil
	}
	var keys []SearchKey
	for _, san := range cert.EmailAddresses {
		keys = append(keys, SearchKey{Kind: KindSubject, Value: []byte(san)})
	}
	for _, uri := range cert.URIs {
		keys = append(keys, SearchKey{Kind: KindSubject, Value: []byte(uri.String())})
	}
	for _, name := range cert.DNSNames {
		keys = append(keys, SearchKey{Kind: KindSubject, Value: []byte(name)})
	}
	for _, ext := range cert.Extensions {
		switch {
		case ext.Id.Equal(oidFulcioIssuer):
			var issuer string
			if _, err := asn1.Unmarshal(ext.Value, &issuer); err == nil {
				keys = append(keys, SearchKey{Kind: KindIssuer, Value: []byte(issuer)})
			}
		case ext.Id.Equal(oidFulcioIssuerLegacy):
			keys = append(keys, SearchKey{Kind: KindIssuer, Value: ext.Value})
		}
	}
	return keys
}

// decodeBase64 decodes a standard base64 field, returning nil on failure.
func decodeBase64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil
	}
	return b
}

// bucketRecordSize is the size of one bucket record: a 32-byte key and a
// big-endian entry index.
const bucketRecordSize = 32 + 8

// buckets accumulates search index records by bucket. A bucket blob is the
// concatenation of its records, sorted, so every mirror that saw the same
// entries builds the identical blob.
type buckets map[int][]byte

// add files the keys of the entry at index.
func (b buckets) add(index int64, keys []SearchKey) {
	for _, k := range keys {
		key := k.Key()
		rec := append(slices.Clone(key[:]), binary.BigEndian.AppendUint64(nil, uint64(index))...)
		n := bucketOf(key)
		b[n] = append(b[n], rec...)
	}
}

// recordsOf splits bucket data into records.
func recordsOf(data []byte) [][]byte {
	recs := make([][]byte, 0, len(data)/bucketRecordSize)
	for i := 0; i+bucketRecordSize <= len(data); i += bucketRecordSize {
		recs = append(recs, data[i:i+bucketRecordSize])
	}
	return recs
}

// sortedBucket returns the bucket's records concatenated in sorted order,
// with duplicates removed.
func sortedBucket(data []byte) []byte {
	recs := recordsOf(data)
	slices.SortFunc(recs, slices.Compare)
	recs = slices.CompactFunc(recs, slices.Equal)
	out := make([]byte, 0, len(recs)*bucketRecordSize)
	for _, r := range recs {
		out = append(out, r...)
	}
	return out
}

// lookupBucket returns the entry indexes filed under key in a sorted bucket
// blob.
func lookupBucket(data []byte, key [32]byte) []int64 {
	recs := recordsOf(data)
	i := sort.Search(len(recs), func(i int) bool { return slices.Compare(recs[i][:32], key[:]) >= 0 })
	var out []int64
	for ; i < len(recs) && slices.Equal(recs[i][:32], key[:]); i++ {
		out = append(out, int64(binary.BigEndian.Uint64(recs[i][32:])))
	}
	return out
}

// A Hit is one log entry a search matched, with the entry bytes proven to
// be in the tree the search was answered under.
type Hit struct {
	Index int64
	Entry []byte
}

// A SearchResult is the answer to one search: the entries found, and the
// tree and manifest the answer was computed under. An empty Hits is a
// negative answer, and it is only as good as the manifest root that names
// the bucket it was read from.
type SearchResult struct {
	Key      [32]byte
	Size     int64
	Manifest blobs.Hash
	Hits     []Hit
}

// Search returns the entries filed under key in the tree the index
// describes, each verified by an inclusion proof against tree. A key with
// no entries yields a result with no hits, reported under the manifest root
// the bucket was read from: a negative answer is only as good as the
// manifest that names the bucket it came from.
//
// Search needs no local mirror. A client that has a peer's manifest root
// and a policy-accepted checkpoint can answer from the swarm directly.
func Search(ctx context.Context, ix *Index, tree tlog.Tree, key [32]byte) (SearchResult, error) {
	result := SearchResult{Key: key, Size: ix.Size(), Manifest: ix.Root()}
	bucket, err := ix.Bucket(ctx, bucketOf(key))
	if err != nil {
		return SearchResult{}, err
	}
	for _, index := range lookupBucket(bucket, key) {
		entry, err := Entry(ctx, ix, tree, index)
		if err != nil {
			return SearchResult{}, err
		}
		result.Hits = append(result.Hits, Hit{Index: index, Entry: entry})
	}
	return result, nil
}

// Entry returns the log entry at index, read through the index and verified
// by an inclusion proof against tree.
func Entry(ctx context.Context, ix *Index, tree tlog.Tree, index int64) ([]byte, error) {
	if index < 0 || index >= tree.N {
		return nil, fmt.Errorf("sigstoreiroh: entry %d outside tree of size %d", index, tree.N)
	}
	n := index / tileWidth
	bundle, err := ix.Tile(ctx, tlog.Tile{H: TileHeight, L: EntryLevel, N: n, W: tileWidthAt(tree.N, EntryLevel, n)})
	if err != nil {
		return nil, err
	}
	entries, err := SplitBundle(bundle)
	if err != nil {
		return nil, err
	}
	j := int(index % tileWidth)
	if j >= len(entries) {
		return nil, fmt.Errorf("sigstoreiroh: entry bundle %d holds %d entries, want entry %d", n, len(entries), j)
	}
	proof, err := tlog.ProveRecord(tree.N, index, ix.HashReader(ctx, tree))
	if err != nil {
		return nil, fmt.Errorf("sigstoreiroh: prove entry %d: %w", index, err)
	}
	if err := tlog.CheckRecord(proof, tree.N, tree.Hash, index, tlog.RecordHash(entries[j])); err != nil {
		return nil, fmt.Errorf("sigstoreiroh: check entry %d: %w", index, err)
	}
	return entries[j], nil
}

// Search answers a search from the mirror's own store and head.
func (m *Mirror) Search(ctx context.Context, key [32]byte) (SearchResult, error) {
	ix, head, err := m.indexAndHead(ctx)
	if err != nil {
		return SearchResult{}, err
	}
	return Search(ctx, ix, head.Tree, key)
}

// Entry returns the log entry at index from the mirror's own store,
// verified by an inclusion proof against its head.
func (m *Mirror) Entry(ctx context.Context, index int64) ([]byte, error) {
	ix, head, err := m.indexAndHead(ctx)
	if err != nil {
		return nil, err
	}
	return Entry(ctx, ix, head.Tree, index)
}

// indexAndHead returns the mirror's index and accepted head together.
func (m *Mirror) indexAndHead(ctx context.Context) (*Index, tlogiroh.Checkpoint, error) {
	ix, err := m.Index(ctx)
	if err != nil {
		return nil, tlogiroh.Checkpoint{}, err
	}
	head, _, err := m.Head()
	if err != nil {
		return nil, tlogiroh.Checkpoint{}, err
	}
	return ix, head, nil
}
