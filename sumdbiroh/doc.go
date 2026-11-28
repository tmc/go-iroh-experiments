// Package sumdbiroh mirrors and serves the Go checksum database
// (sum.golang.org or any custom Go sumdb) over iroh.
//
// It combines a verifying local [Mirror] backed by content-addressed iroh
// blobs, peer-to-peer checkpoint and tile synchronization over iroh gossip,
// blobs, and optional mDNS LAN discovery ([Node]), and an HTTP [Gateway]
// speaking the exact Go GOSUMDB wire protocol so unmodified go toolchains can
// verify modules through the swarm.
//
// # Verification model
//
// Every byte stored or served by a [Mirror] is verified before acceptance:
//
//   - Signed tree heads (/latest) are verified with [golang.org/x/mod/sumdb/note]
//     against the configured [note.Verifier] and checked against the previously
//     accepted head for rollback ([ErrRollback]) and split-view equivocation
//     ([ErrEquivocation]) via [golang.org/x/mod/sumdb/tlog.CheckTree].
//   - Hash tiles are authenticated against the accepted tree head via
//     [golang.org/x/mod/sumdb/tlog.TileHashReader].
//   - Data tiles are authenticated by checking
//     [golang.org/x/mod/sumdb/tlog.RecordHash] of every record against the
//     verified level-0 hash tile.
//   - Blobs fetched from peers are checked against their requested BLAKE3 hash
//     before Merkle verification runs.
//
// # Derived manifest
//
// For any tree size N, [Mirror.Ingest] computes a deterministic [Manifest]
// (a hierarchy of iroh HashSequences over all data tiles and hash tiles).
// Every honest mirror at size N derives the exact same manifest root hash,
// which is broadcast alongside the signed checkpoint on [TopicID].
//
// # Usage with cmd/go
//
// Run the CLI gateway and point GOSUMDB at it:
//
//	sumdb-iroh serve -listen 127.0.0.1:8091
//	GOSUMDB="sum.golang.org http://127.0.0.1:8091" go mod download
package sumdbiroh
