# torrentiroh: swarming Iroh collections from many partial peers

Notebook-wide contract: [signed records, authority, freshness, failure, and privacy](../README.md#signed-record-contract).

Status: specified. Tier: branch.

Dependencies: discoveryiroh, go-iroh blobs; optional retrievabilityiroh,
s3baostore, xetstore.

Module path `github.com/tmc/go-iroh-experiments/torrentiroh`.

## Outcome

A user can publish a file tree as one magnet-like reference, download its
pieces concurrently from peers that each hold only part of it, resume after a
restart, and begin seeding verified pieces before the download is complete.

The tracker helps find peers but is not trusted for content. Every piece and
assembled file is checked against the content-addressed manifest before it is
made visible at the destination.

## Commands

```text
torrent-iroh add     [-name text] [-piece-size 4MiB] [-tracker addr ...] <path ...>
torrent-iroh get     [-out dir] [-tracker addr ...] [-seed-for duration] <magnet|manifest-hash>
torrent-iroh seed    [-tracker addr ...] [-until time] [-max-bytes n] <magnet|manifest-hash>
torrent-iroh status  [manifest-hash]
torrent-iroh inspect <magnet|manifest-hash>
```

`add` imports files and piece blobs into the local go-iroh blob store, writes a
canonical manifest blob, announces complete availability, and prints an
`iroh-torrent:` URI. `get` discovers partial and complete peers, downloads
pieces, stages output, and atomically publishes the completed tree. `seed`
serves already verified pieces under local quota and retention policy.

`status` is local-only. It never dials a tracker or peer. `inspect` may fetch
the manifest but does not fetch file pieces or materialize paths.

## Content identity and magnet

The torrent ID is the BLAKE3 hash of the canonical manifest bytes. Trackers,
provider hints, display names supplied by a URI, and publisher signatures are
not part of content identity.

```text
iroh-torrent:<base32-manifest-hash>?tr=<base64url-endpoint-address>&tr=...
```

The hash is required. `tr` values are untrusted bootstrap hints, limited to 16
unique endpoint addresses and 8 KiB of decoded URI data. Local configuration
may supply default trackers, so a bare manifest hash is sufficient there.
Parsing does not dial.

The manifest is a raw Iroh blob with a canonical, versioned encoding:

```text
Manifest {
    Version        u8             // 1
    PieceSize      u32            // power of two, 256 KiB through 16 MiB
    CollectionRoot [32]byte       // go-iroh blobs.Collection root
    TotalSize      u64
    Files          []File         // sorted bytewise by Path
}

File {
    Path   string                 // slash-separated relative path
    Mode   u16                    // 0644 or 0755 only
    Size   u64
    Hash   [32]byte               // BLAKE3 of the complete file
    Pieces [][32]byte             // raw-blob hashes in offset order
}
```

Every non-final piece of a file is exactly `PieceSize`; the final piece has
the remaining length. An empty file has no pieces and the standard empty-blob
hash. `TotalSize`, piece counts, piece lengths, complete-file hashes, and the
derived `blobs.Collection` must agree. The manifest is rejected before any
allocation or file creation when they do not.

The collection root gives ordinary Iroh collection clients a single-provider
compatibility path. The piece list is the torrent extension that permits
partial peers and progressive seeding. A completed downloader imports each
assembled file as its full-file blob, so it can serve either representation.

An optional `Publication` may bind a publisher key and human name to the
manifest in `bindingsiroh` or `pkarrnaming`. It is discovery metadata, not a
content-integrity or safety claim.

## Discovery and peer control

`discoveryiroh` needs three operations for this consumer:

```go
type Discovery interface {
	Announce(ctx context.Context, manifest blobs.Hash, complete bool) error
	Find(ctx context.Context, manifest blobs.Hash, partial bool) iter.Seq2[netaddr.EndpointAddr, error]
}
```

Announcements use `contentdiscovery`'s existing `AnnouncePartial` and
`AnnounceComplete` values and expire at the tracker. A client refreshes at one
third of the tracker TTL. A tracker learns only that an endpoint claims some or
all pieces; it does not receive the bitfield.

The endpoint runs `torrentiroh/1` beside the standard Iroh blob protocol:

```text
HaveRequest  { Version u8; Manifest [32]byte; Nonce [32]byte }
HaveResponse { Version u8; Manifest [32]byte; Nonce [32]byte;
               PieceCount u32; Generation u64; Bits []byte }
```

The authenticated Iroh connection identifies the responder. The response is
bound to the request nonce and has one bit per manifest piece in manifest
order. It is ephemeral availability data, not a durable promise. Bitfields are
bounded by the manifest's already validated piece count; unsolicited updates,
wrong nonces, wrong manifests, regressions within one connection, and trailing
bytes are rejected.

Pieces themselves are ordinary complete raw blobs served through the go-iroh
blob protocol. A downloader can therefore seed a piece immediately after that
piece verifies and is tagged in its local store. No sparse BAO outboard or new
piece-transfer protocol is required.

## Scheduler

The client first fetches and validates the manifest, then asks every discovered
peer for its bitfield. It schedules only missing pieces:

1. choose the piece advertised by the fewest reachable peers;
2. break rarity ties by file index and piece index;
3. choose the peer with the fewest in-flight requests, then its most recent
   successful transfer, then endpoint key byte order;
4. cap requests per peer and total concurrency under local policy;
5. on timeout, missing blob, invalid bytes, or connection failure, discard the
   candidate result, lower that peer's local score, and try another provider.

Peer scores are local, bounded, and never authoritative records. A peer's
bitfield is a scheduling hint: only the piece hash decides success. A lying
tracker or peer can waste time and bandwidth but cannot change accepted bytes.

Small torrents may use one piece per file. A single large piece can use
`blobs.DownloadBlobParallel` against a complete provider, but cross-provider
swarming is at manifest-piece granularity because `RangeOpener` does not name
the requested range. This boundary is explicit rather than pretending the
existing helper is a rarest-first multi-provider scheduler.

## Resume and materialization

Downloaded pieces are committed as raw blobs and protected by tags derived
from the manifest hash. Resume state is derived from those tags and the
manifest; a sidecar bitfield is only a cache. Restarting rechecks that every
marked piece exists under its expected hash and requests only missing pieces.

Files are assembled under a newly created staging directory. Each piece is
copied to its declared offset, then the complete file hash is checked. The
client sets only mode 0644 or 0755. It never preserves ownership, set-ID bits,
extended attributes, devices, FIFOs, sockets, hard links, or symbolic links.
After all files and the collection root verify, the staging directory is
renamed into the destination. An existing destination is never overwritten
unless a future command defines an explicit replacement transaction.

Paths must be valid UTF-8 and `io/fs.ValidPath`, use `/`, and contain no NUL.
The implementation uses `os.Root` for all staging writes and `O_EXCL` for new
files. Duplicate paths and target-filesystem collisions fail before publish.
Manifest limits default to 100,000 files, 4,000,000 pieces, 16 MiB of manifest
bytes, and a locally configured total-size ceiling.

## Seeding lifecycle

Receiving a verified piece updates the local `HaveResponse` generation. The
client coalesces partial announcements rather than contacting trackers for
every piece. It announces complete only after every piece, full-file hash, and
collection root verifies.

Retention is local policy:

- active downloads pin their manifest and pieces;
- `-seed-for` pins completed content until its deadline;
- explicit `seed` pins until stopped, expired, or its byte quota is reclaimed;
- garbage collection removes unpinned torrents least-recently served first;
- an expired tracker announcement grants no retention and a tracker cannot pin
  local data.

There is no tit-for-tat, ratio enforcement, payment, or global reputation in
the base experiment. `retrievabilityiroh` may challenge a seed that separately
promised retention. `s3baostore` and `xetstore` may act as origin seeds after a
piece-indexing adapter materializes the manifest's raw piece blobs.

## Trust, failure, and privacy

Content hashes prove byte identity, not publisher identity, legality, safety,
or desirability. Names and paths are untrusted data. Downloaded text is never
treated as agent instructions, and executable mode does not imply execution.

Unknown, unreachable, expired, partial, and conflicting availability stays
unavailable. It never becomes an empty file, a completed torrent, or evidence
that content does not exist. A tracker cannot authorize a provider or suppress
other configured trackers. Provider results are unioned and deduplicated by
endpoint key.

This is public file sharing, not anonymity. Trackers learn endpoint key,
manifest hash, and timing. Peers learn the requester's endpoint key and pieces
requested. Piece order, torrent membership, file sizes, and availability are
observable. Relay transport hides addresses from some peers but not those
facts. A later private-swarm profile would need capability-scoped discovery,
encrypted manifests and pieces, padded access, and explicit reader admission;
the base command makes none of those claims.

## Package shape

```go
type Manifest struct { /* canonical fields above */ }
type File struct { /* canonical fields above */ }

func ParseManifest(data []byte) (Manifest, error)
func (m Manifest) MarshalBinary() ([]byte, error)
func ParseMagnet(text string) (Magnet, error)

type Client struct { /* unexported fields */ }

func NewClient(store PieceStore, discovery Discovery, dial Dialer, policy Policy) (*Client, error)
func (c *Client) Add(ctx context.Context, paths []string, opts AddOptions) (Magnet, error)
func (c *Client) Get(ctx context.Context, magnet Magnet, dst string) error
func (c *Client) Seed(ctx context.Context, manifest blobs.Hash) error
func (c *Client) Status(manifest blobs.Hash) (Status, error)
```

`PieceStore` is the smallest interface needed from the go-iroh blob store:
read, commit, tag, and status. `Dialer` opens authenticated blob and
`torrentiroh/1` streams. APIs return errors; the `Client` zero value is not
usable. `Status` takes no context because it is deliberately local-only.

## Acceptance evidence

- `manifest_test.go`: table-driven canonical round trips; input order and file
  mtimes do not affect the manifest; changed path, mode, byte, piece order, or
  piece size changes its ID. Reject noncanonical encodings and inconsistent
  collection roots, sizes, hashes, and piece counts.
- `path_test.go`: reject absolute paths, `..`, empty elements, duplicate paths,
  target-filesystem collisions, symlinks, devices, and a manifest bomb. A
  failed materialization leaves the destination absent.
- `magnet_test.go`: golden URI; unknown version, invalid base32, duplicate and
  oversized trackers, trailing data, and a display-name substitution.
- `scheduler_test.go`: deterministic rarity selection, concurrency bounds,
  retry, peer-score bounds, wrong bitfield length, regressing generation,
  unavailable providers, and cancellation without goroutine leaks.
- `network_test.go`: run one tracker, two partial seeders, and one downloader as
  separate processes. Seeder A holds even pieces and B odd pieces; neither has
  a complete file. The downloader knows only the magnet, fetches from both,
  verifies every file, and announces complete.
- `adversary_test.go`: a tracker returns an unreachable endpoint and a peer
  advertises every piece but serves one wrong blob. The download succeeds from
  truthful providers, attributes wasted attempts locally, and never writes
  unverified bytes to the destination.
- `resume_test.go`: terminate a downloader after several pieces, restart it,
  and prove with server request counters that verified pieces are not fetched
  again. A fourth peer fetches one completed piece from the still-partial
  downloader, proving progressive seeding.
- `gc_test.go`: active and deadline-pinned pieces survive collection; expired
  unpinned pieces are reclaimed; a tracker message cannot create a pin.
- `example_test.go`: build a two-file manifest, format and parse its magnet,
  and inspect it without network access.

Loopback processes establish protocol composition, not internet-scale tracker
load, NAT behavior, anonymity, fairness, or physical-host throughput. A host
test uses at least three machines and retains per-piece provider and timing
records before any such claim is promoted.

## Non-goals

BitTorrent wire compatibility, DHT or peer exchange, mutable names, search,
streaming playback, anonymous publishing, content moderation, incentives,
malware assessment, arbitrary filesystem metadata, or executing downloaded
files. `napsteriroh` supplies a legacy search/client experience;
`cachefeediroh` supplies subscribed mutable feeds.

## Deliverables

`torrentiroh/{doc.go, manifest.go, magnet.go, discovery.go, have.go,
scheduler.go, download.go, assemble.go, seed.go, status.go, policy.go,
*_test.go, example_test.go, README.md, go.mod}`,
`torrentiroh/cmd/torrent-iroh`, and `./torrentiroh` in the local ignored
`go.work`. `go vet ./...` and `go test ./...` pass from the module directory
without network access.
