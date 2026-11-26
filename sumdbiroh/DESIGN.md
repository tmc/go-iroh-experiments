# sumdbiroh: hosting the Go checksum database on iroh

Status: design for an original experiment. Nothing is implemented yet;
this document is the contract for the `sumdbiroh` module.

## Question

`sum.golang.org` is a single transparency log, operated by Google, that
every `go` command consults. Can its *hosting* (storage, index, serving,
freshness observation, discovery) be spread across an open set of peers
with no distinguished server, while `cmd/go` keeps verifying exactly as it
does today?

Writing cannot be distributed: the log is Google's and the verifier key is
compiled into `cmd/go`. Everything downstream of the operator signature
can be.

## The checksum database, as it exists

Measured 2026-09-01 from https://sum.golang.org (numbers only matter for
sizing; they grow steadily):

| what | value |
|---|---|
| tree size | 61,784,752 records |
| origin line | `go.sum database tree` |
| verifier key | `sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8` (from `cmd/go/internal/modfetch/key.go`) |
| tile height | 8 (256 hashes or records per tile) |
| data tiles | 241,346 full + 1 partial, ~66 KB each, ~15 GB |
| level-0 hash tiles | 241,346 full + 1 partial, 8 KB each, ~1.9 GB |
| level-1 / 2 / 3 hash tiles | 942 / 3 / 0 full, one partial each |

Endpoints: `/latest` (a signed note in C2SP checkpoint format),
`/lookup/M@V` (record ID, record text, and the latest signed tree),
`/tile/8/L/N[.p/W]` for hash tiles and `/tile/8/data/N[.p/W]` for record
tiles. Tile indexes above 999 use the `x123/456` path form.

`cmd/go` trusts the server for nothing but availability: every lookup is
checked by an inclusion proof against the tree head, every new head by a
consistency proof against the saved one, and the head by the pinned key.
A mirror is chosen with `GOSUMDB="sum.golang.org+033de0ae+... https://host"`
or by a `GOPROXY` that answers `/sumdb/sum.golang.org/...` paths. Neither
changes the verification.

Verified in this session: `tlogiroh.ParseCheckpoint` and
`tlogiroh.Policy.Open` accept the live `/latest` note unchanged with the
key above (origin `go.sum database tree`), so the checkpoint, policy and
witness code in `tlogiroh` applies as-is.

## What "fully distributed" means here

- No mirror is special. Any peer may join, hold a subset, serve, leave.
- No peer-authored index that others must trust. The mapping from tile
  coordinates to bytes is *derived* from the log, so every honest peer
  computes the same one and disagreement is detectable.
- Integrity comes from Google's signature and Merkle proofs, as today.
  iroh adds content addressing, so a fetched tile is also checked against
  the hash it was requested by before any proof runs.
- The only residual trust is in availability and freshness, and freshness
  is the one thing the design has to add machinery for.

## Architecture

Four roles, all in one binary, any subset per process:

- **ingest**: follow `/latest`, fetch new full tiles from
  `sum.golang.org` or from peers, verify, store as blobs, update the
  derived manifest, announce.
- **mirror**: hold blobs, serve them over the iroh blobs ALPN, register
  them with content trackers.
- **gateway**: local HTTP server speaking the sumdb protocol to `go`.
- **witness**: `tlogiroh.Witness` unchanged, cosigning Google's heads.

### Tiles as blobs

A full tile at a given coordinate is immutable and byte-identical from
every source, so its blob hash is a global dedup key: two mirrors that
ingested independently hold the same blob, and a client can fetch it from
either. Partial tiles exist only at the right edge of each level. A partial
of width W is the first 32·W bytes of the eventual full tile, so once the
full tile exists a partial is served as a byte range of it (iroh blob range
requests are bao-verified). Until then the edge partial is its own blob,
keyed with its width exactly as `tlogiroh` does (`.w/<www>`), and replaced
when the level fills.

Data tiles are stored whole. A record is served by slicing the data tile
(records are newline-terminated `go.sum` lines; the tile is the
concatenation), which is what `sumdb.Server` does through `ReadRecords`.

### The index is derived, not authored

For a tree of size N the set of (coordinate, blob hash) pairs is a function
of the log. The **manifest** for size N is:

```
manifest(N)   = HashSeq[ level-manifest(data), level-manifest(0), level-manifest(1), ... ]
level-manifest = HashSeq[ chunk_0, chunk_1, ... ]        one chunk per 4096 tiles
chunk_i        = HashSeq[ hash(tile i·4096), ..., hash(tile i·4096+4095) ]
```

A HashSeq is the iroh collection primitive (a blob of concatenated 32-byte
hashes). At today's size the data level is 59 chunks of 128 KB; only the
last chunk of each level changes between checkpoints, so successive
manifests share almost all chunk blobs. Any ingesting peer computes the
identical manifest hash for size N; the hash is announced alongside the
checkpoint and mismatching announcements are a signal that one peer is
wrong (or that the log did something surprising), in the same way
`tlogiroh` treats split checkpoints.

The manifest replaces `tlogiroh`'s single-writer doc. A doc is optional
sugar for interactive browsing and is not on the trust path; if one is
kept, its keys must stay prefix-free.

### Lookup

`/lookup/M@V` needs `module@version → record index`. Google keeps a
server-side map. Here the map is also derived: scanning data tiles yields
every `(module, version, index)` triple. Distributing 61.8M entries:

- Bucket by `blake3(module path) mod 2^16`. Each bucket is a sorted,
  length-prefixed list of `(module, version, index)`; at today's size a
  bucket is ~940 entries, ~50 KB. Bucket blobs hang off the manifest as one
  more level (`level-manifest(lookup)`), so they are content-addressed and
  converge like tiles.
- A positive answer is self-verifying: `go` demands the inclusion proof.
- A negative answer is the trust-sensitive case. A gateway accepts "not
  found" only from a bucket blob whose hash is in the current manifest,
  never from a peer's bare word, so a lying peer cannot hide a version
  without also forging a manifest that no honest peer will confirm.
- Rebuilding all 65,536 buckets per checkpoint is wasteful; only buckets
  touched by the new records change, and the rest reuse their blobs.

Phase 0 forwards `/lookup` to `sum.golang.org` while serving tiles from
iroh. It is a milestone, not the end state.

### Checkpoints, witnesses, freshness

Ingest polls `/latest` and broadcasts the note on gossip topic
`tlogiroh.TopicID("go.sum database tree")` in the `tlogiroh` envelope.
Witnesses run `tlogiroh.Witness` with Google's verifier as the operator;
gateways apply a `tlogiroh.Policy` with K-of-N witnesses before adopting a
head. `note.Open` in `cmd/go` ignores signatures from keys it does not
know, so a cosigned note can be served on `/latest` unchanged (to be
confirmed by test in phase 2).

Google's checkpoints carry no timestamp, so a peer set that stops
ingesting freezes its clients on an old head without any signature
failing. This is the freeze attack `tlogiroh` deferred and it is the main
open problem here. The design commits to C2SP `cosignature/v1` style
timestamped witness signatures: a gateway refuses to serve a head whose
newest witness timestamp is older than a configured window, and falls back
to `sum.golang.org` directly when it can reach it.

### Discovery

Mirrors publish their endpoint under a well-known pkarr name via
`pkarrnaming` and register tile and chunk blobs with `contentdiscovery`
trackers. Gossip topic neighbors double as a peer list. A gateway with no
peers and no network answers from its local store or fails closed.

### Gateway

`sumdb.NewServer(ops)` from `golang.org/x/mod/sumdb` already implements
the HTTP surface; the experiment implements `sumdb.ServerOps`:

| method | backed by |
|---|---|
| `Signed` | latest policy-accepted head |
| `ReadTileData` | tile blob by coordinate through the manifest |
| `ReadRecords` | data tile blob, sliced |
| `Lookup` | bucket blob |

Pointing `go` at it: `GOSUMDB="sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8 http://127.0.0.1:PORT"`.
The gateway also answers `/sumdb/sum.golang.org/...` so it can sit behind
a `goproxyiroh` gateway (sibling experiment) as its sumdb passthrough.

### Ingest and verification

Ingest never stores a byte it has not verified. Hash tiles are checked with
`tlog.TileHashReader` against the accepted head before storage; a data
tile is accepted only if `tlog.RecordHash` of each record equals the
corresponding leaf in the verified level-0 tile. Because verification is
against the head and not the source, a peer is as good a source as Google,
and a bootstrapping mirror can pull ~17 GB from neighbors in parallel
instead of from `sum.golang.org` (which rate-limits). Partial mirroring is
first-class: hash tiles only (~2 GB) is enough to serve proofs, and data
tiles can be held by range.

### Reuse from tlogiroh

Used unchanged: `Checkpoint`, `ParseCheckpoint`, `Policy`, `Witness`,
`TopicID`, envelope, `BlobGetter`, `DialBlobGetter`, the tile key scheme.
Not used: `Operator` (there is no local writer), the single-writer doc as
index. Import `tlogiroh` as a module dependency rather than copying; if
that pulls in too much, lift the shared pieces into an internal package
of `tlogiroh` first.

## Trust summary

| property | who is trusted | how it is checked |
|---|---|---|
| record contents | Google's key + Merkle tree | `cmd/go`, unchanged |
| tile bytes | nobody | blob hash, then Merkle |
| coordinate → hash mapping | nobody | derived manifest; cross-peer agreement |
| positive lookup | nobody | inclusion proof in `cmd/go` |
| negative lookup | manifest-bound bucket | bucket hash present in manifest |
| freshness | K-of-N witnesses | timestamped cosignatures (phase 2) |
| availability | the swarm | replication, discovery |

## Plan

- **M0 gateway**: one process; `ServerOps` over blobs cached from
  `sum.golang.org`; lookup forwarded. Acceptance: `GOSUMDB` pointed at it,
  `go mod download` of a real module verifies with `GOFLAGS=-mod=mod`.
- **M1 mirror-to-mirror**: manifest; second process ingests from the
  first over the blobs ALPN with no access to `sum.golang.org`; both
  announce identical manifest hashes for the same size.
- **M2 witnesses**: `tlogiroh.Witness` cosigning Google's heads; gateway
  policy K-of-N; test that `cmd/go` accepts the cosigned `/latest`;
  timestamped cosignatures and the staleness window.
- **M3 lookup buckets**: derived, manifest-bound negative answers; drop
  the forward.
- **M4 discovery**: pkarr name and content trackers; a gateway that finds
  peers with nothing but the well-known name.

Deferred: tile pruning, bao-range serving of partials, incentives for
mirroring (see `x402iroh`), and multi-log support (other C2SP logs would
fit the same shape with a different origin and key).

## Open questions

- Chunk size for manifests: 4096 tiles keeps chunks at 128 KB and the data
  level under 60 chunks today; revisit when per-update churn is measured.
- Whether `tlogiroh`'s witness cosignature format should move to C2SP
  `cosignature/v1` (timestamped) for both experiments at once.
- How much of `sum.golang.org`'s rate limiting a single bootstrapping
  ingestor hits, and whether the first mirror must therefore be seeded
  from an existing local `GOMODCACHE`'s tile cache (`$GOMODCACHE/cache/download/sumdb/`).
- Bucket count: 2^16 fixed, or derived from tree size so buckets stay near
  a target size as the log grows.
