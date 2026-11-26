# sigstoreiroh

`sigstoreiroh` mirrors and serves a [C2SP tlog-tiles](https://c2sp.org/tlog-tiles)
transparency log — by default Sigstore's Rekor v2 — from a swarm of iroh
peers with no distinguished server.

Rekor v2 is the log every `cosign`, `sigstore-go` and `gitsign` verification
consults. It is one operator behind one CDN. This experiment asks whether
its *hosting* can be spread across an open set of peers while readers keep
verifying exactly as they do today, and answers four questions with running
code:

1. **An unmodified reader verifies against a mirror.** A mirror's gateway
   serves `/checkpoint`, `/tile/<L>/<N>[.p/<W>]` and
   `/tile/entries/<N>[.p/<W>]` byte-identically to the origin, so a client
   built on `tlog.TileHashReader` — or `sigstore-go` pointed at a rewritten
   trusted root — verifies unchanged.
2. **Freshness is proven, not assumed.** Rekor's checkpoints already carry
   timestamped [cosignature/v1](https://c2sp.org/tlog-cosignature) witness
   signatures. This module verifies them, emits them, and refuses a head
   whose newest cosignature is older than a configured window. That is the
   freeze attack the sibling `sumdbiroh` design left open.
3. **The search Rekor v2 dropped comes back, derived.** Artifact digests
   map to log entries through an index every mirror computes identically
   from the entry bundles. A hit carries an inclusion proof; a miss is
   reported with the manifest root it was answered under.
4. **The same code serves any tlog-tiles log.** Nothing above the embedded
   keys is Rekor-specific.

## How it works

**Tiles are blobs.** A full tile is immutable and byte-identical from every
source, so its BLAKE3 blob hash is a global dedup key and a peer is as good
a source as the CDN. Every fetched blob is checked against the hash it was
requested by before any Merkle proof runs.

**The index is derived, not authored.** The *manifest* for a tree of size N
is a hash sequence of level manifests — entry bundles, hash level 0, hash
level 1, …, search buckets — each a hash sequence of chunks of 4096 tile
hashes. Every honest mirror computes the same root for N, so a mismatch
between two peers is evidence one of them is wrong. Successive manifests
share almost all chunk blobs: appending one entry to a 300-entry tree
rewrites the entry-bundle, level-0 and bucket levels and reuses level 1
unchanged.

**Ingest verifies before it stores.** Hash tiles are authenticated with
`tlog.TileHashReader` against the accepted checkpoint, which checks each
tile through its parents up to the root hash. An entry bundle is accepted
only when the leaf hashes of its framed entries equal the verified level-0
tile. Because verification is against the checkpoint and not the source,
`-from-peers` bootstrapping is as safe as fetching from the origin.

**Freshness is a policy.** A `Policy` names the log key, the witness keys,
K, and a maximum age; `Open` returns the checkpoint and the cosignatures
that make it fresh. `Witness` cosigns what it can prove consistent from
tiles it verified itself.

**Search buckets hang off the manifest.** Each entry yields searchable keys
— artifact digest, signing certificate and public key SHA-256, certificate
subject alternative names, Fulcio OIDC issuer — hashed as
`blake3(kind || 0x00 || value)` and filed in one of 65,536 sorted bucket
blobs by the key's first 16 bits. A negative answer is trusted only as far
as the manifest root that names the bucket it came from.

## Try it

The whole flow runs on loopback in `TestNetworkMirrorFromPeer`: mirror A
ingests over HTTP, mirror B ingests only from A over the iroh blobs ALPN
with no read base at all, both derive the identical manifest, B's gateway
serves tiles byte-identical to the origin, a plain `tlog.TileHashReader`
client verifies an inclusion proof against B, and a witness cosignature
makes B's head fresh until a fake clock passes the window.

```sh
go test -run TestNetworkMirrorFromPeer -v
```

Against the real log:

```sh
# the head, and how long ago each witness cosigned it
sigstore-iroh status

# verify the live checkpoint, its cosignatures, and tile 0 against the root
SIGSTOREIROH_LIVE=1 go test -run TestLive -v
```

## cmd/sigstore-iroh

```
sigstore-iroh mirror  [-log url] [-store dir] [-ticket t] [-from-peers]
sigstore-iroh serve   [-listen addr] [-store dir] [-ticket t] [-from-peers]
sigstore-iroh witness -key file [-store dir] [-ticket t]
sigstore-iroh status  [-ticket t]
sigstore-iroh search  [-ticket t] <sha256>
sigstore-iroh verify  [-ticket t] <bundle.json>
sigstore-iroh trustedroot [-listen addr] <trusted_root.json>
```

`serve` mirrors and gateways; `-from-peers` never contacts the origin.
`status`, `search` and `verify` are clients: they join the gossip topic,
take a peer's announcement, and read through that peer's manifest without
mirroring anything themselves — searching a 90-million-entry log must not
require holding it.

Point an unmodified Sigstore verifier at a local gateway:

```sh
sigstore-iroh serve -store ~/rekor &
sigstore-iroh trustedroot trusted_root.json > local_root.json
cosign verify-blob --trusted-root local_root.json ...
```

The rewrite changes one `tlogs[].baseUrl` and leaves every key, log id and
validity window untouched, so the reader's trust is unchanged.

## Keys

`keys.go` is generated by `internal/mkkeys`, which fetches the Rekor log key
from Sigstore's TUF trusted root
(`sigstore/root-signing/targets/trusted_root.json`) and each witness key
from that witness's own published configuration page, checking every
declared key id against the key material before writing it.

```sh
go generate ./...
```

Keys as of 2026-09-01: log `log2025-1.rekor.sigstore.dev+cf119915`,
witnesses `witness.stagemole.eu+67f7aea0`,
`staging.witness.transparency.goog/ring-any-bells+2e1a8dc9`, and
`witness.navigli.sunlight.geomys.org+a3e00fe2`.

## Deviations from SPEC.md

- **Entry bundle framing.** The spec says entry bundles are
  "varint-length-prefixed". They are not: `c2sp.org/tlog-tiles` specifies
  "sequences of big-endian uint16 length-prefixed log entries", and the
  live log's bundles are exactly that. `SplitBundle` implements the uint16
  framing, and `TestRekorEntryBundle` confirms it against real bytes by
  hashing each framed entry to its slot in the real level-0 tile.
- **Three witnesses, not two.** The spec names two witnesses on Rekor's
  checkpoints. As of 2026-09-01 there are three:
  `witness.navigli.sunlight.geomys.org` has joined. All three keys are
  embedded and all three verify.
- **`tlogiroh.Policy` and `tlogiroh.Witness` are not reused directly.**
  `tlogiroh.Policy` parses a checkpoint as exactly three lines and knows
  nothing of timestamps, and `tlogiroh.Witness` reads through a doc-based
  `Source` this module does not have. `sigstoreiroh.Policy` and
  `sigstoreiroh.Witness` are their tlog-tiles equivalents: extension lines
  are tolerated (kept in the signed text, out of the parsed checkpoint) and
  cosignature timestamps are checked. Reused unchanged from `tlogiroh`:
  `Checkpoint`, `ParseCheckpoint`, `TopicID`, `BlobGetter`,
  `StoreBlobGetter`, `DialBlobGetter`, `Equivocation`, `EquivocationError`
  and the `Err*` sentinels.
- **No `tlogiroh.Operator` in the tests.** An `Operator` publishes the
  sumdb tile layout with no entry bundles, so it cannot serve the
  tlog-tiles read API the mirrors ingest. `testlog_test.go` builds an
  equivalent synthetic tlog-tiles log directly on
  `golang.org/x/mod/sumdb/tlog` and signs its checkpoints with
  `sumdb/note`, which is what `Operator` does internally.
- **The manifest always carries the search bucket level.** The spec calls
  the buckets "one more manifest level" without saying whether it is
  optional. It is not: two mirrors must agree on the manifest for a tree,
  so the level is always present, with `blobs.EmptyHash` for empty buckets.
  Its position is `1 + the number of hash levels`, which the tree size
  determines.
- **No iroh doc.** The manifest replaces `tlogiroh`'s single-writer doc
  entirely, as the `sumdbiroh` design proposed; there is no doc anywhere in
  this module. A mirror announces `(checkpoint note, manifest root)` on the
  gossip topic and peers resolve everything from the root.
- **Search key kinds are explicit.** The spec says keys are
  `blake3(kind || value)`; this module hashes `kind || 0x00 || value` so a
  digest cannot collide with a certificate hash by concatenation.
- **`sigstore-iroh verify` checks inclusion, not the whole bundle.** It
  reads the `logIndex` of each entry a bundle names, fetches that entry
  through the swarm with an inclusion proof against the policy-accepted
  head, and compares it with the bundle's `canonicalizedBody`. Certificate
  chain and signature verification stay with `sigstore-go` and `cosign`;
  Fulcio is a documented non-goal.
- **`-from-peers` fetches blobs from the ticket's peer.** A gossip
  announcement names the manifest root but not an address to fetch it from,
  so a peer-only mirror uses the peer its `-ticket` names. Content
  discovery (`contentdiscovery`, `pkarrnaming`) would remove that
  restriction and is left for a follow-on, as the spec's "discovery"
  milestone is not in this module's deliverables.
- **`trustedroot` is a subcommand, not just a helper.** The spec asks for a
  `trustedroot.go` helper; it exists, and the command exposes it because a
  rewritten root is what makes an unmodified reader use the gateway.

## Non-goals

Writing to the log, Rekor v1's frozen Trillian shards, Fulcio and
certificate issuance, CT logs (the same shape, a follow-on), a full TUF
client, and tile pruning. See `doc.go`.
