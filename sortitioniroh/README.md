# sortitioniroh

Verifiable committee selection over iroh: a roster-VRF beacon whose seed no
single member controls, and a deterministic draw that anyone can recompute for
any past epoch from public data.

Every K-of-N in this repository's experiments — `tlogiroh` witnesses, notaries,
reviewers — is a hand-written list of keys. This module replaces that list with
a lottery. `WitnessPolicy` is the proof point: a `tlogiroh.Policy` whose witness
set is the committee the beacon drew.

## How it works

Each epoch runs in four steps.

1. The roster authority writes a signed `EpochHeader` into an iroh doc: the
   epoch, the roster digest, the beacon name, the suite, a deadline, and an
   optional anchor. Enrolling endpoints and choosing when an epoch opens are its
   only powers; it contributes no randomness.
2. Each roster member computes an RFC 9381 ECVRF proof over the epoch's
   `BeaconContext`, wraps it in a signed `MemberOutput`, and broadcasts it on
   the gossip topic `blake3("sortitioniroh/beacon/v1\n" + beaconID)`.
3. Every peer runs a `Collector` — validating each output, recording
   equivocations — and at the deadline finalizes a `Transcript` giving every
   roster member a status: published, withheld, equivocated, or invalid. Peers
   announce their transcripts and compare `EpochDigest`; a mismatch means a
   partition, not an attack, since every output carries its own proof.
4. The authority appends the outputs, the transcript, and each committee draw to
   a `tlogiroh` log, so `Audit` recomputes any epoch from the log alone.

The VRF key is the endpoint key. `vrf.NewKeyFromSeed` over an iroh endpoint's
secret seed yields the endpoint's own ed25519 public key — both libraries clamp
the first half of SHA-512 over the seed the same way — so an endpoint id is also
its VRF verification key and there is no key registration. `TestVRFKeyIsEndpointKey`
holds that.

## The anchor

A member that has seen everyone else's output can withhold its own and so choose
between two seeds. A version-2 transcript closes that: the epoch header pins the
hash of the latest witnessed `tlogiroh` checkpoint, the transcript commits to it
before the seed is taken, and the seed mixes it in. A withholder can then delay
an epoch but not steer it.

## Compatibility

The record encodings, domain strings, and seed derivation are those of
`mlx-go-ccl/mgccl/sortition`, reimplemented here rather than imported, so a
transcript produced by either implementation verifies in the other.
`testdata/v1.txtar` is that implementation's vector file, copied with an
attribution line; `vectors_test.go` rebuilds its fixture from scratch and
reproduces the recorded transcript digest
`c6aa5b4054dfd24135cfe224e150f6abc82cc9cf45bab51b6a2b1f1e3b17dca2`.

## Command

```
sortition-iroh authority -key <file> [-beacon <name>] [-store <dir>] [-bind <addr>]
sortition-iroh enroll    -ticket <t> -authority-key <file> <endpoint-id>
sortition-iroh epoch     -ticket <t> -authority-key <file> [-deadline <d>] [-anchor <hash>]
sortition-iroh member    -ticket <t> -key <file> [-purpose <p>] [-required <k>]
sortition-iroh select    -ticket <t> -epoch <n> [-purpose <p>] [-required <k>]
sortition-iroh audit     -ticket <t> -epoch <n>
```

The authority serves the roster doc, the record blobs, and the audit log, and
prints one doc ticket. Everything else a reader needs — the authority's endpoint
key, the beacon name, the log's namespace and note key — is written in the doc,
so the ticket is the only thing to pass around.

```sh
sortition-iroh authority -key auth.key -beacon smoke -store . &
sortition-iroh member -ticket "$T" -key member1.key &
sortition-iroh enroll -ticket "$T" -authority-key auth.key "$MEMBER1"
sortition-iroh epoch  -ticket "$T" -authority-key auth.key -deadline 12s
sortition-iroh audit  -ticket "$T" -epoch 1
```

## Non-goals

Self-selection (Algorand style, where a member reveals only if its own output
beats a threshold), weighted tickets, threshold beacons, multi-authority
rosters, and any stake or payment semantics. `doc.go` says why.

## Deviations from SPEC.md

- **Version-2 transcripts move the finalizer out of the seed.** The spec has
  every peer finalize its own transcript and expects them to agree. In the
  reference layout the finalizer is part of the prefix the seed commits to, so
  each peer would derive a different seed and draw a different committee. A
  version-2 transcript carries the finalizer after the seed instead, and adds
  `EpochDigest` (the transcript without its finalizer or signature) as the value
  peers compare and `BindingDigest` as the value a `SelectionRequest` binds.
  Version-1 records are untouched, so the vectors still reproduce. The collector
  always produces version 2; version 1 is read, not written.
- **`Select` and `Candidates` take `[]NodeID`, not `[]key.EndpointID`.**
  `NodeID` is what the records encode — an endpoint id in its canonical string
  form — so the pure functions stay usable on foreign transcripts whose node ids
  are not endpoint keys. `Node.Committee` takes `[]key.EndpointID` as specified.
- **`NewCollector` takes the beacon context, `Finalize` takes a `key.SecretKey`.**
  As specified. The finalizer must be a roster member, which is why the
  command's authority enrolls itself.
- **`ParseSelectionRequest` requires fewer fields than the reference.**
  `SessionID`, `GenerationID`, `Subject`, and `StageID` are mgccl concepts;
  they are kept in the record and in the canonical encoding, so requests
  cross-verify, but a request that leaves them empty parses here.
- **Threshold mode is not implemented.** `Mode` has only `roster-vrf` and
  `ThresholdResult` is absent; a version-1 threshold transcript does not parse.
- **Files.** The spec's file list plus `authority.go` (the roster-doc writer and
  its audit log) and `log.go` (the audit log entries and `Audit`).
- **Additions to the listed API.** `Node.Join` and `Node.Topic` (a node must
  join a beacon's topic with bootstrap addresses before participating),
  `Node.Agreement` and `Node.Evidence`, `NewRosterEntry`, `NewEpochHeader`,
  `NewMemberOutput`, `Authority`, `DocSource`, `BeaconInfo`, `Audit`, and the
  package-level `Committee` and `Request` that `Node.Committee` delegates to.
- **The network test's tlogiroh witnesses are colocated.** The sortition
  protocol runs over real loopback endpoints — seven of them, with a withholder
  and an equivocator — but the witnesses cosigning the audit log read it from
  the operator's own stores rather than over the network. `tlogiroh`'s own
  network test covers the networked log; a second doc namespace served from a
  second endpoint would add nothing here.
- **`github.com/tmc/vrf v0.1.0` is not published.** The tag exists only in the
  local checkout, so `go.mod` requires it but `go.sum` has no entry for it and
  local development needs
  `go work edit -replace github.com/tmc/vrf=../vrf`.
