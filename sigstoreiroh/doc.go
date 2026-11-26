// Package sigstoreiroh mirrors and serves a C2SP tlog-tiles transparency
// log, such as Sigstore's Rekor v2, from a swarm of iroh peers.
//
// The log is read exactly as [c2sp.org/tlog-tiles] defines it: a signed
// [c2sp.org/tlog-checkpoint] note, hash tiles of height 8, and entry
// bundles. A [Mirror] fetches those resources from the origin or from
// another mirror, verifies every hash tile against the checkpoint with
// [tlog.TileHashReader] and every entry bundle against the verified level-0
// tile, and stores what it verified as iroh blobs. A [Gateway] serves the
// same read API back on loopback, so an unmodified tlog-tiles reader
// verifies against a mirror exactly as it does against the origin.
//
// Nothing but availability is trusted. Full tiles are immutable and
// byte-identical everywhere, so a blob hash is a global dedup key and a
// peer is as good a source as the origin CDN; a fetched blob is checked
// against the hash it was requested by before any Merkle proof runs.
//
// # The manifest
//
// The map from tile coordinates to blob hashes is derived, not authored.
// The manifest for a tree of size N is a hash sequence of level manifests
// (entry bundles, hash level 0, hash level 1, ..., search buckets), each a
// hash sequence of chunks of [ChunkSize] tile hashes. Every honest mirror
// computes the same manifest root for N, so a mismatch between peers is
// evidence that one of them is wrong. The root is announced alongside the
// checkpoint on the gossip topic [tlogiroh.TopicID] derives from the log
// origin, and [Status] reports it.
//
// # Freshness
//
// A signed checkpoint carries no timestamp, so a swarm that stops ingesting
// would freeze its clients on an old head without any signature failing.
// This is the freeze attack the sibling sumdbiroh design left open, and the
// answer here is [c2sp.org/tlog-cosignature]: witnesses countersign
// checkpoints with a timestamped cosignature/v1 signature, and a [Policy]
// accepts a head only when at least K known witnesses cosigned it within
// MaxAge. Rekor's checkpoints already carry such cosignatures, and
// [Witness] emits them.
//
// # Search
//
// Rekor v2 dropped the artifact-digest lookup its predecessor had. This
// package restores it as a derived index that nobody has to trust: entry
// bundles are scanned for searchable values (artifact digests, signing
// certificate and public key hashes, certificate subjects and issuers),
// each hashed into a key and filed in one of [BucketCount] sorted bucket
// blobs whose hashes are one more manifest level. A positive answer carries
// an inclusion proof; a negative answer is accepted only from a bucket
// whose hash is in the manifest, and is reported with that manifest root.
//
// # Non-goals
//
// Writing to the log (submission stays with the origin API), Rekor v1 and
// its frozen Trillian shards, Fulcio and the certificate issuance side of
// Sigstore, Certificate Transparency logs (the same shape, a follow-on), a
// full TUF client (verifier keys are embedded by go:generate with their
// source recorded, see keys.go), and tile pruning.
//
// [c2sp.org/tlog-tiles]: https://c2sp.org/tlog-tiles
// [c2sp.org/tlog-checkpoint]: https://c2sp.org/tlog-checkpoint
// [c2sp.org/tlog-cosignature]: https://c2sp.org/tlog-cosignature
package sigstoreiroh
