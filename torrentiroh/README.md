# torrentiroh

`torrentiroh` swarms an iroh collection from many partial peers. A publisher
splits a file tree into fixed-size pieces, stores each piece as an ordinary raw
iroh blob, and writes a canonical manifest. The BLAKE3 hash of the manifest
bytes is the torrent ID, and a magnet URI carries that ID plus untrusted
tracker hints:

```
iroh-torrent:<base32-manifest-hash>?tr=<base64url-endpoint-address>&dn=<name>
```

A downloader fetches the manifest, asks each discovered peer for its
availability bitfield over ALPN `torrentiroh/1`, schedules the rarest missing
piece first, and fetches each piece as a complete raw blob over the standard
iroh blob protocol. There is no sparse outboard and no new transfer protocol,
so a downloader can seed a piece the moment that piece verifies.

The manifest also names a `blobs.Collection` root derived from the same files,
so an ordinary single-provider iroh collection client can fetch the tree
without knowing anything about pieces.

## What is and is not trusted

Trackers and peers are found, not trusted.

- A bitfield is a scheduling hint. Only the piece hash decides whether bytes
  are accepted, so a lying tracker or peer can waste time and bandwidth but
  cannot change accepted bytes.
- Content hashes prove byte identity, not publisher identity, legality, safety,
  or desirability. Names and paths are untrusted data: downloaded text is never
  treated as agent instructions, and an executable mode bit does not imply
  execution.
- Unknown, unreachable, expired, partial, and conflicting availability stays
  unavailable. It never becomes an empty file, a completed torrent, or evidence
  that content does not exist.
- Retention is local. An expired tracker announcement grants no retention, and
  nothing a tracker or peer sends can create a pin.

This is public file sharing, not anonymity. A tracker learns an endpoint key, a
manifest hash, and timing. A peer learns the requester's endpoint key and which
pieces it asked for. Piece order, torrent membership, file sizes, and
availability are all observable. A private-swarm profile would need
capability-scoped discovery, encrypted manifests and pieces, padded access, and
explicit reader admission; this package makes none of those claims.

## Manifest

The manifest is a raw iroh blob with one canonical big-endian encoding:

```
u8        version (1)
u32       piece size, a power of two in [256KiB, 16MiB]
[32]byte  blobs.Collection root over the files
u64       total size
u32       file count
  u16     path length
  []byte  path, slash-separated, io/fs.ValidPath, valid UTF-8, no NUL
  u16     mode, 0644 or 0755
  u64     size
  [32]byte  BLAKE3 of the complete file
  u32     piece count
  [32]byte  piece hash, in offset order
```

Files are sorted bytewise by path, so input order and file timestamps do not
affect the torrent ID. Every derived quantity is recomputed on parse rather
than trusted: piece counts and lengths from the file sizes, the total size from
the files, and the collection root from the file hashes. A manifest is rejected
before any allocation proportional to the content it claims, and trailing bytes
are rejected, so re-encoding a parsed manifest reproduces its input exactly.

Limits: 100,000 files, 4,000,000 pieces, 16 MiB of manifest bytes, and a
locally configured total-size ceiling (`Policy.MaxTotalSize`).

## Availability protocol

`torrentiroh/1` carries one exchange per stream:

```
HaveRequest  { u8 version; [32]byte manifest; [32]byte nonce }
HaveResponse { u8 version; [32]byte manifest; [32]byte nonce;
               u32 pieceCount; u64 generation; u32 length; []byte bits }
```

The authenticated iroh connection identifies the responder. Both messages carry
every length they need, so neither side depends on the other closing its send
side. A response is rejected when it names another manifest, echoes the wrong
nonce, claims a piece count the manifest does not have, has a bitfield of the
wrong length, sets padding bits past the last piece, or reports a generation
lower than one already seen on that peer. A peer that does not know the torrent
answers with a zero piece count and an empty bitfield.

## Scheduling

The client asks every discovered peer for its bitfield, then schedules only
missing pieces:

1. the piece advertised by the fewest usable peers;
2. ties broken by manifest order, which is file index then piece index;
3. among peers holding that piece: fewest requests in flight, then the most
   recent successful transfer, then the lower endpoint key;
4. bounded by `MaxRequestsPerPeer` and `MaxConcurrentRequests`;
5. on a timeout, missing blob, invalid bytes, or connection failure the
   candidate result is discarded, the peer's local score drops, and another
   provider is tried.

Peer scores are local, bounded, and never recorded or shared. A peer that
reaches the score floor is not selected again for that download. The plan is
deterministic: the same peers, bitfields, and outcomes produce the same
requests.

Cross-provider swarming is at manifest-piece granularity. A single large piece
can use `blobs.DownloadBlobParallel` against one complete provider, but
`RangeOpener` does not name the requested range, so that helper is not a
multi-provider rarest-first scheduler and this package does not pretend it is.

## Resume, materialization, retention

Verified pieces are committed as raw blobs and named by tags derived from the
manifest hash, so resume state needs no sidecar file: a new client over the same
store rediscovers every torrent it holds and rechecks each marked piece against
its expected hash before requesting anything.

Files are assembled in a fresh staging directory through an `os.Root`, each
created with `O_EXCL`, and the tree is renamed into place only after every file
hash and the collection root verify. An existing destination is never
overwritten, and a failed download leaves the destination absent. Only mode
0644 or 0755 is reproduced: never ownership, set-ID bits, extended attributes,
devices, FIFOs, sockets, hard links, or symbolic links.

Retention is local policy, expressed as pins:

- an active download pins its manifest and pieces;
- `-seed-for` pins completed content until a deadline;
- `seed` pins until stopped or until a byte quota reclaims it;
- `collect` releases expired pins, then releases seeds over the quota
  least-recently-served first, then asks the store to collect what no tag
  names any more.

There is no tit-for-tat, ratio enforcement, payment, or global reputation.

## Command

```sh
torrent-iroh add     [-name text] [-piece-size size] [-tracker addr ...] path ...
torrent-iroh get     [-out dir] [-tracker addr ...] [-peer addr ...] [-seed-for d] magnet
torrent-iroh seed    [-tracker addr ...] [-until time] [-max-bytes n] magnet
torrent-iroh status  [magnet]
torrent-iroh inspect magnet
torrent-iroh collect [-max-bytes n]
```

`status` is local-only: it binds no endpoint and dials nothing. `inspect` may
fetch the manifest but never a file piece, and writes nothing to the
destination filesystem.

A tracker or peer is written as `id@addr[,addr]` — the form
`contentdiscovery`'s `content-tracker` prints — or as the opaque hint a magnet
carries. A tracker answers with endpoint keys, not addresses, so reaching a
peer also needs an address-lookup service: the command uses the public pkarr
service by default, `-no-lookup` turns that off, and `-peer` names peers
directly for a swarm that has no lookup service at all.

A full local run:

```sh
# terminal 1: a tracker (from the contentdiscovery module)
content-tracker -listen '[::1]:0'
# prints: id <hex>  /  ip [::1]:<port>

# terminal 2: publish and seed
TR=<id>@[::1]:<port>
torrent-iroh add  -dir /tmp/seeder -no-lookup -tracker "$TR" ./tree
torrent-iroh seed -dir /tmp/seeder -no-lookup -tracker "$TR" "$MAGNET"
# prints: peer <id>@[::1]:<port>

# terminal 3: download
torrent-iroh get -dir /tmp/getter -no-lookup -tracker "$TR" -peer "$PEER" \
    -out /tmp/out "$MAGNET"
```

## Evidence

`go test ./...` runs entirely on loopback and needs no internet access.

- `manifest_test.go` — canonical round trips, input-order and timestamp
  independence, ID sensitivity to path, mode, content, piece order, and piece
  size, and rejection of noncanonical or inconsistent encodings.
- `path_test.go` — unsafe paths, duplicates, target-filesystem collisions,
  symlinks, devices, a piece-count bomb, and the guarantee that a failed
  materialization leaves the destination absent.
- `magnet_test.go` — golden URI, bare hash, display-name substitution, and the
  malformed and oversized cases.
- `scheduler_test.go` — rarest-first and its tie-breaks, determinism,
  concurrency bounds, score bounds, wrong bitfield length, regressing
  generation, unavailable providers, retry past a lying peer, and cancellation
  without goroutine leaks.
- `network_test.go` — a tracker, two seeders holding even and odd pieces, and a
  downloader, as four separate operating-system processes. Neither seeder holds
  a complete file; the downloader starts from the magnet and announces complete.
- `adversary_test.go` — a tracker that names an endpoint which does not exist
  and a seeder that advertises every piece but serves one of them as the bytes
  of another. The download completes from the truthful provider.
- `resume_test.go` — an interrupted download, restarted, proven by the seeder's
  own request counters not to re-fetch verified pieces, and a fourth peer
  fetching a piece from the still-partial downloader.
- `gc_test.go` — active and deadline pins survive collection, expired unpinned
  content is reclaimed, a seed quota releases the least recently served first,
  and no number of availability queries creates a pin.

These establish protocol composition, not internet-scale tracker load, NAT
behavior, anonymity, fairness, or physical-host throughput. A host test needs at
least three machines and per-piece provider and timing records before any such
claim.

## Deviations from the spec

- `SPEC.md` sketches `Get(ctx, magnet, dst)` and `Seed(ctx, manifest)`. Both
  take an options struct here, because `-seed-for`, `-until`, and `-max-bytes`
  have to reach them.
- The spec lists `discoveryiroh` as a dependency. That module does not exist,
  so the `Discovery` interface it describes is defined here and implemented
  over `contentdiscovery`, plus a static peer list and a union of both.
- `TrackerDiscovery.Locate` is an explicit seam the spec does not name. A
  tracker answers with endpoint keys, so something must turn a key into a
  dialable address; in production that is an iroh address-lookup service, and
  in the tests it is a static book.
