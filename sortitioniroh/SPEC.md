# sortitioniroh: verifiable committee selection over iroh

Status: specification for an original experiment in go-iroh-experiments.
Module path `github.com/tmc/go-iroh-experiments/sortitioniroh`.

## Question

Every K-of-N in this repository's experiments (tlogiroh witnesses,
notaryiroh notaries, osqueryiroh reviewers and mixes, replay witnesses
for training steps, executors for LLM build actions) is today a
hand-written list of keys. Can committees instead be drawn by a
verifiable lottery over an enrolled roster, with no coordinator, such that
anyone can recompute who was chosen for any past epoch from public data,
no single party controls the randomness, and a peer running many
endpoints gains nothing?

The design is the roster-VRF beacon from `mlx-go-ccl/mgccl/sortition`
(read it at /Volumes/tmc/go/src/github.com/tmc/mlx-go-ccl/mgccl/sortition
for reference: `records.go`, `canonical.go`, `validation.go`, `select.go`,
`collector.go`, `testdata/v1.txtar`), reimplemented here in full with iroh
as roster storage, transport, and audit trail. **Do not import
mlx-go-ccl.** Reuse its domain-separated canonical encodings and its
`testdata/v1.txtar` vectors (copy the file with an attribution line) so a
transcript produced by either implementation verifies in the other.
Where mgccl types are tied to its own packages (`topology.NodeID`,
`attest.Registry`), substitute iroh-native ones: node identity is
`key.EndpointID`; eligibility is a signed roster in an iroh doc.

## Two designs, one chosen

- **Roster-VRF beacon (chosen).** Every roster member publishes a VRF
  output over a shared beacon context; the collected outputs form a
  transcript; the seed derives from the transcript; committee selection is
  a deterministic permutation of the candidates by the seed. Everyone
  knows the committee before it acts, which is right for witnesses and
  reviewers that must be reachable.
- **Self-selection (Algorand style).** Each member privately compares its
  own VRF output to a threshold and reveals only if selected. Hidden until
  reveal, which suits roles that act by broadcasting. Not implemented
  here; documented in `doc.go` as the alternative and why it was not
  chosen for this batch.

## Keys

RFC 9381 suite ECVRF-EDWARDS25519-SHA512-ELL2 from
`github.com/tmc/vrf` (v0.1.0). The VRF private key is derived from the
iroh endpoint's secret seed (`vrf.NewKeyFromSeed`), and the test
`TestVRFKeyIsEndpointKey` asserts that the resulting VRF public key
equals the endpoint's ed25519 public key bytes, so an endpoint ID is also
its VRF verification key and no key registration is needed. If the
derivation does not line up (the two libraries clamp or hash the seed
differently), fall back to a separate VRF key published in the roster
entry and record the deviation.

## Records

Reimplement these with the mgccl canonical encodings and domain strings
so vectors match (domains `mlx-go-ccl/sortition/beacon-context/v1`,
`.../member-output/v1`, `.../transcript/v1`, `mlx-go-ccl/beacon-seed/v1`,
`mlx-go-ccl/verify-select/v1`, `.../ticket/v1`):

```
BeaconContext   { Epoch u64; RosterDigest; BeaconID, Suite string }          Digest() is the VRF input
MemberOutput    { Version; Epoch; RosterDigest; BeaconID, Suite, BeaconKeyID, TransportKeyID; NodeID; InputDigest; PublishedAt; Output, Proof, Signature }
Transcript      { Version; Epoch; RosterDigest; BeaconID, Suite; Finalizer; DeadlineID; Mode; Availability; Members []{NodeID, Status, OutputDigest}; ResultDigest, Seed; Signature }
SelectionRequest{ Version; TranscriptDigest, Seed; ... Purpose string; CandidateSetDigest; Required u32; Algorithm string; ... }
SelectionResult { Version; RequestDigest, CandidateSetDigest; Selected []NodeID; Skipped []{NodeID, Reason} }
```

Member statuses: published, withheld, equivocated, invalid. `Seed(result,
transcript)` and `Select(transcript, request, candidates)` are pure
functions with the mgccl semantics: uniform permutation, one equal ticket
per candidate, `Required` taken from the front. Add one iroh-specific
extension, clearly marked as a version-2 field so version-1 vectors still
verify: an optional `Anchor` digest mixed into the seed, set to the hash
of the latest witnessed `tlogiroh` checkpoint. With the anchor, a member
that withholds its output can delay an epoch but cannot bias its seed,
which is the cheap answer to the withholding problem mgccl leaves to its
gated threshold mode.

## Roster

An iroh doc, single writer (the roster authority for this experiment;
multi-authority is future work), keys prefix-free (see `tlogiroh/doc.go`
on prefix shadowing):

```
member/<endpoint-id>/m     value: signed RosterEntry { NodeID; Weight u32 (always 1 in v1); Attestation []byte (opaque, optional); Since u64 }
epoch/<epoch>/e            value: signed EpochHeader { Epoch; RosterDigest; BeaconID; Suite; Deadline u64; Anchor }
```

`RosterDigest` is the canonical digest of the sorted member set, so a
roster change is a new epoch. Eligibility is the roster, which is what
stops an adversary from adding endpoints at will.

## Protocol per epoch

1. The authority writes `EpochHeader` for epoch e (Sybil-gated by the
   roster; its only power is timing).
2. Each member computes the VRF over `BeaconContext.Digest()`, wraps it
   in a signed `MemberOutput`, and broadcasts on gossip topic
   `blake3("sortitioniroh/beacon/v1\n" + BeaconID)`.
3. Every peer runs a `Collector`: validates each output (roster
   membership, suite, input digest, VRF proof against the member's key,
   outer signature), records equivocations (two different outputs from
   one member in one epoch), and at `Deadline` finalizes a `Transcript`
   with statuses for every roster member. Finalization is deterministic
   given the same set of received outputs; peers compare transcript
   digests over gossip and a mismatch is reported (it means a partition,
   not an attack, because every output is self-certifying).
4. The transcript and each `SelectionRequest`/`SelectionResult` pair are
   appended to a `tlogiroh` log by the authority, so any epoch's
   committee can be recomputed and audited later.

Committee selection for a purpose: build a `SelectionRequest` naming the
purpose, the candidate set (roster minus exclusions the request states),
and `Required`; call `Select`; the result is verifiable by anyone holding
the transcript.

## API

```go
func VRFKey(sk key.SecretKey) (vrf.PrivateKey, vrf.PublicKey)
type Roster struct{ ... }                       // parsed from the doc; Digest(), Members(), Contains()
type Collector struct{ ... }
func NewCollector(roster Roster, ctx BeaconContext) *Collector
func (c *Collector) Add(out MemberOutput) error
func (c *Collector) Finalize(finalizer key.SecretKey, deadlineID uint64, anchor Digest) (Transcript, error)
func Seed(result Digest, t Transcript) Digest
func Select(t Transcript, req SelectionRequest, candidates []key.EndpointID) (SelectionResult, error)
func Verify(t Transcript, outputs []MemberOutput, roster Roster) error   // full offline recheck

// Node runs the per-epoch protocol over iroh.
type Node struct{ ... }
func NewNode(ep *iroh.Endpoint, g *gossip.Gossip, roster Source) *Node
func (n *Node) Participate(ctx context.Context, epoch EpochHeader) error       // publish own output
func (n *Node) Collect(ctx context.Context, epoch EpochHeader) (Transcript, error)
func (n *Node) Committee(t Transcript, purpose string, required int, exclude []key.EndpointID) (SelectionResult, error)

// Adapters for the sibling experiments.
func WitnessPolicy(t Transcript, res SelectionResult, origin string, operator note.Verifier, keys map[key.EndpointID]note.Verifier, k int) (tlogiroh.Policy, error)
```

`WitnessPolicy` is the proof point: a `tlogiroh.Policy` whose witness set
is the sortition committee rather than a fixed list.

## Command

```
sortition-iroh authority -key file [-store dir]                 # roster doc + epoch headers + log; prints ticket
sortition-iroh enroll    -ticket t -authority-key file <endpoint-id>
sortition-iroh member    -ticket t -key file                    # participate in every epoch, collect, print committees
sortition-iroh epoch     -ticket t -authority-key file -deadline 30s [-anchor <checkpoint-hash>]
sortition-iroh select    -ticket t -epoch N -purpose p -required K
sortition-iroh audit     -ticket t -epoch N                     # recompute transcript + selections from the log and compare
```

## Tests

- `vectors_test.go`: every record in the copied `testdata/v1.txtar`
  round-trips and digests identically (this is the cross-implementation
  compatibility claim).
- `vrf_test.go`: `TestVRFKeyIsEndpointKey`; proof verifies against the
  endpoint ID; tampered proof fails.
- `collector_test.go`: valid output accepted; wrong roster, wrong suite,
  wrong input digest, bad proof, bad signature each rejected with the
  right status; equivocation recorded; withheld member marked at deadline;
  finalization deterministic across two collectors fed the same outputs in
  different orders.
- `select_test.go`: permutation is uniform over many seeds (chi-square
  sanity, loose bound); `Required` > candidates rejected; candidate-set
  digest binding; anchor changes the seed, absence of anchor reproduces
  the v1 vectors.
- `network_test.go`: authority plus six members on loopback; one epoch;
  all peers finalize the same transcript digest; a member that withholds
  is marked withheld and the epoch still finalizes; a member that
  equivocates is marked; `Committee` for purpose "witness" with
  `Required` 3 yields the same set on every peer; then the tlogiroh
  integration: an operator publishes a checkpoint, only the three chosen
  members cosign it, and a client with `WitnessPolicy` (K=2) accepts it
  while a checkpoint cosigned only by non-selected members is rejected.
  Finally `audit` recomputes the epoch from the log alone.
- `example_test.go`: package `Example` selecting a committee from a
  transcript.

## Non-goals

Self-selection mode, weighted tickets, threshold beacons, multi-authority
rosters, and any stake or payment semantics. Document each in `doc.go`.

## Deliverables

`sortitioniroh/{doc.go, records.go, canonical.go, vrf.go, roster.go,
collector.go, select.go, node.go, policy.go, testdata/v1.txtar,
*_test.go, example_test.go, README.md, go.mod}`,
`sortitioniroh/cmd/sortition-iroh`, `./sortitioniroh` in the repository
`go.work` (local, gitignored) and README table. `go vet ./...` and `go
test ./...` pass from the module directory.
