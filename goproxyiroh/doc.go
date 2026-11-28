// Package goproxyiroh serves the Go module proxy protocol from an iroh swarm.
//
// A [Gateway] speaks the GOPROXY protocol
// (https://go.dev/ref/mod#goproxy-protocol) on a local address, so an
// unmodified go command with GOPROXY pointed at it downloads modules from
// the swarm. What the swarm does not hold, the gateway fetches from an
// upstream proxy and publishes, so every gateway becomes a mirror of what
// it has served and the next gateway does not need upstream at all.
//
// # Trust
//
// The go command verifies every zip and go.mod against go.sum, or for a new
// entry against the checksum database. A proxy is therefore trusted for
// availability, not integrity, and that is unchanged here: a peer that
// serves the wrong bytes is caught by the go command. iroh narrows the
// surface further, because module files are content-addressed blobs that a
// gateway verifies against the hash it asked for; the only thing a peer can
// lie about is the mapping from a module version to a bundle hash. Module
// versions are immutable, so a mapping the go command has verified once is
// good forever.
//
// # Content
//
// The three files of one module version are stored as three blobs, tied
// together by a [Bundle]: a hash sequence blob of exactly the info, mod,
// and zip hashes. The hash of that blob is the unit of announcement and
// lookup. Keeping the files apart lets the .mod-only requests of minimal
// version selection skip the zip, and lets identical go.mod files across
// versions share one blob.
//
// # Index
//
// One iroh doc namespace per swarm holds the index. Every gateway is a
// writer, with its own author key, under keys of the form
//
//	m/<escaped module path>/@v/<escaped version>/b   value: bundle hash
//
// The list and @latest endpoints are not stored: they are derived by
// scanning the key prefix of a module and applying the go command's own
// rules ([List] and [Latest]). Two gateways writing the same key is
// expected and harmless, since the go command verifies the result either
// way; when they disagree the earliest entry wins, and no gateway ever
// deletes another's entry.
//
// iroh-docs inserts delete older entries whose keys extend the new key, so
// index keys must be prefix-free. The terminal "/b" segment is what makes
// them so; do not add a key form without one.
//
// # Gossip
//
// Gateways announce new versions on the swarm's gossip topic ([TopicID],
// [Announce]) as a one-byte kind followed by a postcard-encoded
// [Published]. An announcement is a latency hint that lets a gateway fetch
// a version before the index has synced; doc sync remains authoritative for
// what the swarm holds.
//
// # Access and Caching
//
// A swarm ticket ([Node.Ticket]) carries the namespace secret so peers can
// publish newly fetched versions. For consumers that should only verify and
// fetch modules without write access to the index, [Node.ReadOnlyTicket]
// issues a read-only capability and [NewReadOnlyNode] runs a read-only mirror.
//
// On disk, [NewCache] wraps a [blobs.FSStore] with a bounded LRU byte budget,
// untagging least-recently-used blobs and running [blobs.FSStore.GC] when the
// cache exceeds its limit. Local networks can enable zero-config peer
// resolution via [StartMDNS] and [PublishEndpointMDNS].
//
// # Non-goals
//
// Serving the checksum database from the swarm: /sumdb/ requests are passed
// through to the upstream proxy verbatim, and a sibling experiment covers
// the database itself. Private-module authentication: read-only tickets
// separate write capability from read capability, while module contents
// remain readable to anyone holding the namespace ID. GOPROXY list semantics:
// a gateway falls back to a single upstream URL, not a "," or "|" separated
// list. GOPRIVATE, GONOSUMDB, and GONOSUMCHECK: the go command owns those
// and never asks the proxy about a module they exclude. Incentives for
// mirroring: a gateway mirrors because it fetched, not because it was paid.
// Streaming: responses are buffered whole, since the protocol has no partial
// content.
package goproxyiroh
