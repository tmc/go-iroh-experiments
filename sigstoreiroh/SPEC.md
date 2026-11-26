# sigstoreiroh: Sigstore's transparency log on an iroh swarm

Status: specification for an original experiment in go-iroh-experiments.
Module path `github.com/tmc/go-iroh-experiments/sigstoreiroh`.

## Question

Sigstore's Rekor v2 is a C2SP tlog-tiles transparency log of signing
events (hashed artifacts, certificates, attestations). It is read by
`cosign`, `sigstore-go`, `gitsign`, and package managers, and it is hosted
by one operator behind a CDN. Can the log be mirrored and served by a swarm
of iroh peers with no distinguished server, such that:

1. an unmodified tlog-tiles reader (sigstore-go, cosign v3) verifies
   against a local gateway exactly as it does against the origin;
2. freshness is proven rather than assumed, by verifying the timestamped
   witness cosignatures Rekor's checkpoints already carry;
3. the search capability Rekor v2 dropped (artifact digest to log entries)
   is restored as a *derived* index that every mirror computes identically
   and no one has to trust;
4. the same code serves any tlog-tiles log, so the sibling
   `sumdbiroh` design becomes one instance of this module.

## The log, as measured 2026-09-01

| what | value |
|---|---|
| origin | `log2025-1.rekor.sigstore.dev` |
| read base | `https://log2025-1.rekor.sigstore.dev/` |
| checkpoint | `/checkpoint`, C2SP checkpoint note, origin line above |
| size | 91,897,612 entries |
| hash tiles | `/tile/<L>/<N>[.p/<W>]`, height 8, 8 KB full; `x` path form above 999 |
| entry tiles | `/tile/entries/<N>[.p/<W>]`, ~400-700 KB, varint-length-prefixed entries (tlog-tiles spec) |
| entry format | JSON, `kind: hashedrekord` etc., `apiVersion: 0.0.2` |
| witness cosignatures on the checkpoint | `witness.stagemole.eu`, `staging.witness.transparency.goog/ring-any-bells`, C2SP `cosignature/v1` (timestamped) |
| verifier keys | from Sigstore's TUF `trusted_root.json` (log public key with `validFor`); obtain via the TUF client flow or the `sigstore/root-signing` repository and embed with `go:generate`, documenting the source URL and fetch date |

Also relevant: Rekor v1 (`rekor.sigstore.dev/api/v1/log`) is a different
format (Trillian, JSON API, shards) and is out of scope beyond noting that
its shards are frozen.

`golang.org/x/mod/sumdb/tlog` implements the tile math (tile paths, hash
tiles, `TileHashReader`, inclusion and consistency proofs); reuse it. The
tlog-tiles `x` path form and the entry-tile framing are the only pieces
`tlog` lacks; implement those in `tiles.go`.

## Trust model

Readers trust the log key and Merkle proofs, as today. A mirror can lie
about nothing except availability. Witness cosignatures give freshness:
a checkpoint is fresh if at least K configured witnesses cosigned it with
a timestamp within a window. Content addressing means every tile is
verified against the hash it was requested by before any proof runs. The
derived search index is trusted by nobody: a positive hit is proven by
inclusion, a negative answer is accepted only from a bucket whose hash is
in the manifest for the current tree size.

## Shape

Package `sigstoreiroh` with roles in one binary:

```
sigstore-iroh mirror  -log <base-url> -store dir [-ticket t] [-from-peers]   # ingest, verify, store, announce
sigstore-iroh serve   -store dir -listen 127.0.0.1:8100 [-policy p]          # tlog-tiles read gateway
sigstore-iroh witness -ticket t -key file                                     # cosign checkpoints (cosignature/v1)
sigstore-iroh search  -ticket t <sha256>                                      # entries for an artifact digest
sigstore-iroh verify  -ticket t <bundle.json>                                 # offline check of a sigstore bundle's log entry
sigstore-iroh status  -ticket t                                               # head, witness freshness, manifest hash
```

Reference implementations in this repo: `tlogiroh` for checkpoints,
`Policy`, `Witness`, gossip envelope, `BlobGetter`, `DialBlobGetter`;
`sumdbiroh/DESIGN.md` (branch `sumdbiroh`) for the manifest and lookup
bucket design, which this module implements generically; `goproxyiroh`
(branch `goproxyiroh`) for gateway, ticket and disk-store layout.

## Tiles as blobs, manifest as index

Identical to the sumdbiroh design, made generic over a `Log`:

```go
type Log struct {
	Origin   string
	Base     string          // HTTP read base, "" when ingesting from peers only
	Verifier note.Verifier   // log key
	Height   int             // 8
}
```

- Full tiles are immutable and byte-identical everywhere; blob hash is
  the dedup key. Edge partials are keyed with their width (`.w/<www>`)
  until the level fills.
- The **manifest** for tree size N is a HashSeq of level manifests
  (entries, hash level 0, 1, ...), each a HashSeq of chunks of 4096 tile
  hashes. Every honest mirror computes the same manifest hash for N; it is
  announced with the checkpoint on gossip topic
  `tlogiroh.TopicID(origin)`, and a mismatch between peers is reported by
  `status`.
- Ingest verifies hash tiles with `tlog.TileHashReader` against the
  accepted checkpoint before storing, and verifies each entry tile by
  recomputing leaf hashes (`tlog.RecordHash` over each framed entry) and
  matching the level-0 tile. Ingest from peers (`-from-peers`) uses the
  same verification, so bootstrapping a 40+ GB mirror can be done from
  neighbors instead of the origin CDN.

## Witnesses and freshness

Implement C2SP `cosignature/v1`: the signature line `— <name> <base64>`
where the signature bytes are a 4-byte key ID, an 8-byte big-endian unix
timestamp, and an ed25519 signature over
`cosignature/v1\ntime <ts>\n` + the checkpoint text. Verify the two
existing Rekor witnesses (keys from their published witness config;
document the source) and run our own witness with `tlogiroh.Witness`
extended to emit cosignature/v1 lines. The gateway policy names witnesses,
K, and a maximum age; `status` prints each witness's latest timestamp.
This is the freshness answer the `sumdbiroh` design left open, and the
module should say so in `doc.go`.

## Derived search index

Rekor v2 has no lookup endpoint. Build one from entry tiles:

- For each entry, extract the searchable keys: artifact digest
  (`spec.hashedRekordV002.data.digest` and equivalents for other kinds),
  the signing certificate's SHA-256, and the certificate's subject and
  issuer OIDs when present. Keys are `blake3(kind || value)`.
- Bucket by the first 16 bits of the key into 65,536 sorted bucket blobs
  of `(key, index)` pairs; bucket hashes form one more manifest level.
  Only buckets touched by new entries change per checkpoint.
- `search <sha256>` resolves the bucket through the manifest, fetches it,
  and returns entry indexes with inclusion proofs. A negative answer is
  reported with the manifest hash it was answered under.

## Gateway

`serve` implements the tlog-tiles read API on loopback: `/checkpoint`,
`/tile/<L>/<N>[.p/<W>]`, `/tile/entries/<N>[.p/<W>]`, with the `x` path
form, plus `/search/<sha256>` (an extension, JSON). `/checkpoint` serves
the origin's signed note with witness cosignatures intact. An unmodified
sigstore-go or cosign v3 reader configured with a trusted root whose
`tlogs[].baseUrl` points at the gateway verifies unchanged; the module
ships a small `trustedroot.go` helper that rewrites a trusted root's log
base URL to the gateway and leaves keys untouched.

## Tests

- `tiles_test.go`: tlog-tiles path forms including `x` segments, partial
  suffixes, entry-tile framing round trip against a fixture entry tile
  (store a small real prefix in `testdata/`, documented with its source).
- `cosignature_test.go`: verify a captured real Rekor checkpoint with its
  two witness lines (fixture in `testdata/`), reject a tampered timestamp,
  emit and verify our own.
- `manifest_test.go`: two independent ingests of a synthetic log (built
  with `tlogiroh.Operator`) yield the same manifest hash; chunk reuse
  across successive sizes.
- `search_test.go`: bucket build and lookup; negative answer carries the
  manifest hash.
- `network_test.go`: mirror A ingests a synthetic tlog-tiles log served by
  an `httptest.Server`; mirror B ingests only from A over the blobs ALPN
  with no HTTP base; both announce the same manifest hash; B's gateway
  serves tiles byte-identical to the origin; a client built on
  `tlog.TileHashReader` verifies an inclusion proof against B; a witness
  cosigns and B's `status` reports it fresh; advancing the fake clock
  past the window flips it to stale.
- `live_test.go` (skipped unless `SIGSTOREIROH_LIVE=1`): fetch the real
  checkpoint and first hash tile, verify the log signature and both
  witness cosignatures, and verify tile 0 against the checkpoint.
- `example_test.go`: package `Example` verifying a checkpoint.

## Non-goals

Writing to Rekor (submission stays with the origin API), Rekor v1 shards,
Fulcio and the certificate side of Sigstore, CT logs (same shape; a
follow-on), full TUF client implementation (keys are embedded by
`go:generate` with the source recorded), and tile pruning. Document each
in `doc.go`.

## Deliverables

`sigstoreiroh/{doc.go, log.go, tiles.go, ingest.go, manifest.go,
cosignature.go, search.go, gateway.go, trustedroot.go, keys.go (generated
keys with go:generate directive), testdata/, *_test.go, example_test.go,
README.md, go.mod}`, `sigstoreiroh/cmd/sigstore-iroh`, `./sigstoreiroh` in
the repository `go.work` (local, gitignored) and README table. `go vet
./...` and `go test ./...` pass from the module directory without network
access.
