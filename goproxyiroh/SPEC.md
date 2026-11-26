# goproxyiroh: the Go module proxy on top of iroh

Status: specification for an original experiment in go-iroh-experiments.
Module path `github.com/tmc/go-iroh-experiments/goproxyiroh`.

## Question

Can the Go module proxy protocol (the `GOPROXY` surface documented at
https://go.dev/ref/mod#goproxy-protocol) be served from a swarm of peers
with no central server, such that an unmodified `go` command downloads
modules from a local gateway, every gateway becomes a mirror of what it
has fetched, and integrity still rests on `go.sum` and the checksum
database exactly as it does today?

## Trust model, stated first

The `go` command verifies every downloaded zip and go.mod against `go.sum`
or, for new entries, against the checksum database (`sum.golang.org`). A
proxy is therefore trusted for availability only, not integrity. That
property carries over unchanged: a peer that serves a wrong zip is caught
by `go`, and a peer that serves a wrong `.info` can at worst misreport a
commit time. What iroh adds is that bytes are content-addressed, so a
gateway also verifies each blob against the hash it asked for, and the
mapping from `module@version` to blob hashes is the only thing a peer can
lie about. Because module versions are immutable (a version's zip hash is
pinned by the checksum database forever), a mapping seen once and verified
by `go` can be cached forever.

## Shape

- Package `goproxyiroh`: the swarm. Module version files are iroh blobs,
  a `Bundle` collection ties the three files of one version together, an
  iroh doc is the shared index from `module@version` to bundle hash, and a
  gossip topic announces newly published versions so replicas learn of
  them without polling.
- `cmd/goproxy-iroh`: a gateway. It serves the GOPROXY HTTP protocol on
  127.0.0.1, answers from the swarm when it can, falls through to an
  upstream proxy (default `https://proxy.golang.org`) when it cannot, and
  publishes everything it fetched upstream into the swarm so the next
  gateway does not need upstream.

Reference implementations in this repo: blob storage, doc timeline keys,
and `BlobGetter`/`DialBlobGetter` in `tlogiroh` (`source.go`,
`operator.go`, `network_test.go`), and the ticket/CLI layout in
`tlogiroh/cmd/tlog-iroh`.

## Content layout

For one module version `M@V` (with `M` escaped per `module.EscapePath`
and `V` per `module.EscapeVersion`):

```
blob  info   the .info JSON bytes exactly as served upstream
blob  mod    the go.mod bytes
blob  zip    the module zip bytes
blob  bundle a HashSeq of exactly [info, mod, zip] (three 32-byte hashes)
```

The bundle hash is the unit of announcement and lookup. Storing the three
files as separate blobs lets `.mod`-only requests (the common case during
MVS resolution) avoid fetching the zip, and lets identical go.mod files
across versions deduplicate.

## Index

One iroh doc namespace per swarm; the gateway that starts a swarm creates
it and hands out a doc ticket. Any gateway may write, with its own author
key. Keys, all prefix-free by construction because each ends in a fixed
terminal segment and module paths cannot contain `@`:

```
m/<M>/@v/<V>/b      value: bundle hash (32 bytes), length 96
```

`list` and `@latest` are not stored; they are derived by scanning the key
prefix `m/<M>/@v/` and applying the same rules `go` uses (semver sort,
exclude pseudo-versions from `list`, `@latest` prefers the highest release
then the highest pre-release then falls back to upstream). Two authors
writing the same key is expected and harmless: values are compared, and a
disagreement is logged and resolved in favor of the entry whose zip hash
matches `go.sum` on the next `go` verification, or, absent that signal,
the earliest-timestamped entry. Never delete another author's entry.

Remember iroh-docs prefix shadowing: inserting a key deletes older entries
whose keys extend it. The trailing `/b` segment exists so that no key is a
prefix of another. Do not add keys without a terminal segment.

## Gossip

Topic `blake3("goproxyiroh/v1\n" + namespace)`. Messages are a one-byte
kind then a postcard-encoded payload:

```
1 Published { Module string; Version string; Bundle [32]byte; From [32]byte }
```

A gateway receiving `Published` for a version it does not hold records the
mapping as unverified; it fetches the bundle only on demand. Replicas rely
on doc sync for the authoritative index; gossip is a latency hint.

## Gateway HTTP surface

Implements exactly the upstream protocol so `GOPROXY=http://127.0.0.1:PORT`
works with no other configuration:

```
GET /<M>/@v/list
GET /<M>/@v/<V>.info
GET /<M>/@v/<V>.mod
GET /<M>/@v/<V>.zip
GET /<M>/@latest
GET /sumdb/<name>/...        proxied verbatim to upstream (sumdb passthrough)
```

Resolution order for a version file: local blob store, then swarm peers
(doc replica gives the bundle hash; blobs fetched from the peer that
published it or from any neighbor, via `DialBlobGetter`), then upstream.
On an upstream hit the gateway stores the three blobs and the bundle,
writes the doc key, and broadcasts `Published`. `list` merges the swarm's
versions with upstream's when upstream is reachable and returns the swarm's
alone when it is not (`-offline` forces this). Errors follow the protocol:
404/410 for unknown versions, 5xx for transport failures, never a 200 with
partial content.

## Command

```
goproxy-iroh serve [-listen 127.0.0.1:8090] [-store dir] [-upstream url]
                   [-ticket doc-ticket] [-offline]
goproxy-iroh ticket            # print the doc ticket of a running gateway
goproxy-iroh push <M@V>...     # fetch from upstream and publish, no HTTP serving
```

`serve` with no `-ticket` starts a new swarm and prints its ticket. `-store`
persists blobs and the doc replica on disk across restarts (use the
filesystem-backed blob store from go-iroh if one exists, otherwise a
minimal directory-of-blobs store in `internal/`).

## Tests

- `keys_test.go`: escaping, prefix-freedom for adversarial module paths
  (`a`, `a/b`, `a/@v`, versions `v1`, `v1.0`, `v1.0.0-pre`), list/latest
  derivation against fixed version sets.
- `bundle_test.go`: build and split a bundle, reject bundles with the wrong
  arity.
- `network_test.go`: gateway A with an `httptest.Server` playing upstream
  that serves one fixture module; gateway B joined by A's ticket with an
  upstream that fails every request; B's HTTP surface serves
  `.info/.mod/.zip/list/@latest` for that module, byte-identical to A's,
  and the fake upstream's request log shows B never hit it.
- `gocmd_test.go` (skips if `go` is not on PATH): a temporary module with
  one dependency on the fixture module, `GOPROXY` pointed at gateway B,
  `GOFLAGS=-mod=mod`, `GONOSUMDB`/`GONOSUMCHECK` set for the fixture path
  (it is not in the real checksum database), and `go mod download` and
  `go build` succeed. This is the acceptance test for "unmodified go".
- `example_test.go`: package `Example` publishing a version and reading it
  back through a second node.

## Non-goals

Serving the checksum database itself (passthrough only; a sibling
experiment covers it), authorization or private modules, garbage
collection and quotas, upstream `GOPROXY` list semantics with `|` and `,`
fallbacks beyond a single upstream URL, `GONOSUMDB`/`GOPRIVATE` handling
inside the gateway (the `go` command owns those), and incentives for
mirroring. Document each in `doc.go`.

## Deliverables

`goproxyiroh/{doc.go, keys.go, bundle.go, index.go, node.go, gateway.go,
*_test.go, example_test.go, README.md, go.mod}`,
`goproxyiroh/cmd/goproxy-iroh`, and an entry for `./goproxyiroh` in the
repository `go.work` and README table. All tests pass with
`go test ./...` from the module directory.
