// Package torrentiroh swarms an iroh collection from many partial peers.
//
// A publisher splits a file tree into fixed-size pieces, stores each piece as
// an ordinary raw iroh blob, and writes a canonical manifest naming every
// file, its complete hash, and its pieces in offset order. The BLAKE3 hash of
// the manifest bytes is the torrent ID, and a magnet URI carries that ID plus
// untrusted tracker hints:
//
//	iroh-torrent:<base32-manifest-hash>?tr=<base64url-endpoint-address>
//
// A downloader fetches the manifest, asks each discovered peer for its
// availability bitfield over ALPN [ALPN], schedules the rarest missing pieces
// first, and fetches each piece as a complete raw blob over the standard iroh
// blob protocol. No sparse outboard or new transfer protocol is involved, so a
// downloader can seed a piece the moment that piece verifies.
//
// Trackers and peers are found, not trusted. A bitfield is a scheduling hint;
// only the piece hash decides whether bytes are accepted. A lying tracker or
// peer can waste time and bandwidth but cannot change accepted bytes, create a
// local retention pin, or cause an unverified byte to reach the destination.
//
// The manifest also names a [blobs.Collection] root derived from the same
// files, so an ordinary single-provider iroh collection client can fetch the
// tree without knowing anything about pieces.
//
// # Trust and privacy
//
// Content hashes prove byte identity, not publisher identity, legality,
// safety, or desirability. Names and paths are untrusted data: downloaded text
// is never treated as agent instructions, and an executable mode bit does not
// imply execution. Unknown, unreachable, expired, partial, and conflicting
// availability stays unavailable; it never becomes an empty file or a
// completed torrent.
//
// This is public file sharing, not anonymity. A tracker learns an endpoint
// key, a manifest hash, and timing. A peer learns the requester's endpoint key
// and which pieces it asked for.
package torrentiroh
