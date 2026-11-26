# agreementiroh: a toy Algorand over iroh, finalizing a log with no operator

Status: specification for an original experiment in go-iroh-experiments.
Module path `github.com/tmc/go-iroh-experiments/agreementiroh`.

## Question

Every log in this repository has a single operator that decides what the
next checkpoint is. `sumdbiroh/DESIGN.md` says writing cannot be
distributed; `frostiroh` (planned) distributes the operator's key. This
experiment distributes the decision instead: a committee drawn by
stake-weighted cryptographic sortition runs Algorand's BA⋆ agreement over
iroh-gossip to finalize the next block, and the block is a `tlogiroh`
checkpoint, so the log runs with no operator at all.

Two things are under test: whether Algorand's protocol can be stated
compactly in Go on top of `github.com/tmc/vrf` and go-iroh, and whether
iroh-gossip is a workable substrate for consensus-shaped traffic (many
small votes per second, ordering irrelevant, deduplication essential,
membership churn).

This is a toy: small committees, seconds-long rounds, an in-memory
ledger, and no economics beyond a fixed stake table. It is faithful to
the paper (Gilad et al., "Algorand: Scaling Byzantine Agreements for
Cryptocurrencies", SOSP 2017) in the parts that matter for safety:
sortition, reduction, binary agreement, the two thresholds, and the
tentative/final distinction.

## Reused modules

- `github.com/tmc/vrf` v0.1.0 for ECVRF (RFC 9381). Derive the VRF key
  from the endpoint seed as `sortitioniroh` does (branch `sortitioniroh`,
  see its `vrf.go` and `TestVRFKeyIsEndpointKey`); copy the derivation,
  do not import that module.
- `github.com/tmc/go-iroh-experiments/tlogiroh` for checkpoints,
  `Checkpoint`, tile storage, and clients. Blocks are checkpoints.
- go-iroh `gossip` for votes and proposals, `blobs` for block payloads
  and the entries a block commits.

## Stake and sortition

A `Stake` table is the genesis: `map[key.EndpointID]uint64` of units,
fixed for the experiment (no transfers). Sortition follows the paper's
Algorithm 1:

```
Sortition(sk, seed, role, round, step, τ, w, W) -> (hash, proof, j)
  (hash, proof) = VRF(sk, seed || role || round || step)
  p = τ / W
  j = number of sub-users selected: the largest j such that
      Σ_{k<j} B(k; w, p) <= hash / 2^hashlen < Σ_{k<=j} B(k; w, p)
```

with `w` the account's stake, `W` total stake, `τ` the expected committee
size for the step. `VerifySort(pk, hash, proof, seed, role, round, step,
τ, w, W) -> j` recomputes `j` from a received proof. Use exact binomial
CDF with `math/big` rationals over the 64-byte VRF output interpreted as
a fraction; stakes are small integers in tests so this is fast. The seed
for round r+1 is `VRF(proposer_sk, seed_r || r+1)` from the round's chosen
proposer, falling back to `H(seed_r || r+1)` when the round finalizes an
empty block.

Roles and expected sizes, constants in `params.go` with the paper's
defaults scaled down: proposer τ=3 (lowest hash wins), committee τ=20 for
the toy (paper: 2000), thresholds T_final = 0.74 and T_step = 0.685 of τ.

## Protocol

Per round r with seed s:

1. **Proposal.** Each account runs proposer sortition; winners build a
   block (below), gossip a `Proposal{round, block hash, priority = H(vrf
   hash || sub-user index), proof, j}`, and store the block as a blob.
   Nodes wait λ_proposal and keep the lowest-priority proposal seen.
2. **Reduction** (two steps): vote for the best proposal's hash; if a
   hash reaches T_step·τ votes, vote for it again, else vote for
   `empty(r)`. Output the hash with T_step·τ votes in step 2, else
   `empty(r)`.
3. **Binary agreement** (`BinaryBA⋆`): the paper's loop of up to
   `MaxSteps` steps with the three sub-steps per iteration (vote block,
   vote empty, coin flip from the lowest received VRF hash), returning
   `(hash, final|tentative)`.
4. **Finalization.** A block is `final` when the committee's final-step
   votes reach T_final·τ; otherwise `tentative` and the node continues,
   never finalizing a tentative block on its own. A later final block
   whose chain includes a tentative one finalizes it.

Votes are `Vote{round, step, value, vrf hash, proof, j, sig}` gossiped on
topic `blake3("agreementiroh/v1\n" + genesis hash)`; one topic for all
message kinds with a one-byte kind prefix. Each vote counts `j` times.
Messages from accounts with zero stake, bad proofs, or wrong rounds are
dropped; a node relays only messages it verified (gossip already dedups
identical bytes).

Timing: λ constants in `params.go` (proposal wait, step timeout). A node
that receives T_step·τ votes for a value advances immediately; timeouts
only bound waiting.

## Blocks are checkpoints

A block is:

```
Block { Round u64; Prev [32]byte; Seed [32]byte; Proposer; Entries []blobs.Hash; Checkpoint []byte }
```

`Entries` are the log entries this round appends (any node may submit
candidate entries on the topic; the proposer includes what it has seen,
in hash order). `Checkpoint` is the `tlogiroh` C2SP checkpoint for the
tree after appending `Entries`, with origin `"agreementiroh/" +
genesis-hex`. There is no operator signature: the checkpoint's authority
is the finalization certificate, the set of final-step votes for the
block hash, which every node stores as a blob. `tlogiroh.Policy` cannot
express this; add `Certificate` and `VerifyCertificate(stake, cert,
block) error` here, and an adapter that turns a certificate into
cosignatures by a `tlogiroh.Witness`-shaped signer so existing clients
that only understand K-of-N can consume the log with K set to the
committee threshold. Each node maintains the tree and tiles with
`tlogiroh` machinery (`tlog.TileHashReader` over its own blob store).

## API

```go
type Params struct{ ... }             // τ values, thresholds, λ timings, MaxSteps
type Stake map[key.EndpointID]uint64
func Sortition(sk vrf.PrivateKey, seed [32]byte, role Role, round, step uint64, tau uint64, w, W uint64) (hash [64]byte, proof vrf.Proof, j uint64)
func VerifySort(pk key.EndpointID, hash [64]byte, proof vrf.Proof, seed [32]byte, role Role, round, step uint64, tau, w, W uint64) (j uint64, err error)

type Node struct{ ... }
func NewNode(ep *iroh.Endpoint, g *gossip.Gossip, store blobs.Store, genesis Genesis, p Params) *Node
func (n *Node) Run(ctx context.Context) error
func (n *Node) Submit(ctx context.Context, entry []byte) (blobs.Hash, error)
func (n *Node) Head() (Block, Certificate, bool)              // latest final block
func (n *Node) Blocks() iter.Seq2[Block, Certificate]        // final blocks in order, live
func (n *Node) Client() *tlogiroh.Client                     // over the node's own tiles, policy from certificates

type Certificate struct{ ... }
func VerifyCertificate(stake Stake, p Params, cert Certificate, blockHash [32]byte) error
```

## Command

```
agreement-iroh genesis  -stake "id=100,id=50,..." > genesis.json
agreement-iroh node     -genesis genesis.json -key file [-bootstrap addr] [-listen 127.0.0.1:port]   # runs; HTTP /head, /blocks, /submit
agreement-iroh submit   -node http://127.0.0.1:port "entry"
agreement-iroh watch    -node http://127.0.0.1:port            # stream finalized blocks with certificate checks
agreement-iroh sim      -nodes 10 -rounds 20 [-partition 5s@r5] [-byzantine 0.3]   # in-process simulation, prints per-round stats
```

## Tests

- `sortition_test.go`: binomial selection against the paper's formula
  with `math/big`; expected committee size matches τ over many seeds
  (loose bound); `j` recomputed by `VerifySort`; zero stake never selected;
  proofs bound to role, round and step.
- `ba_test.go`: the BA⋆ state machine driven by a deterministic in-memory
  message bus (no iroh): all honest nodes finalize the same block;
  with an adversary holding 30% of stake voting arbitrarily, safety holds
  (no two honest nodes finalize different blocks in one round) and
  liveness holds within `MaxSteps`; with 40% adversarial stake the test
  documents the expected failure (liveness lost, safety kept).
- `network_test.go`: ten nodes on loopback over real iroh-gossip; twenty
  rounds; every node's final chain is identical; entries submitted at
  random nodes appear in blocks; the `tlogiroh` client on any node
  verifies inclusion of an entry against the certificate-backed
  checkpoint; a partition (drop gossip between two halves for three
  rounds, by closing connections) stalls finalization and the chain
  resumes with one history after healing.
- `certificate_test.go`: forged, undersized, and wrong-round certificates
  rejected.
- `example_test.go`: package `Example` running three in-process nodes
  for two rounds.

Report gossip statistics from the network test (messages per round,
duplicate-suppression ratio) in the README; that is the iroh-gossip
finding.

## Non-goals

Transactions and balances, stake transfers, block rewards, the paper's
network-level assumptions about honest majority of connections,
persistent ledgers, catch-up for nodes that were offline for many rounds
(a node rejoins by fetching blocks from a peer's blob store, unverified
beyond certificates), and any performance claim. Document each in
`doc.go`, with a paragraph on how this relates to `sortitioniroh`
(roster, equal tickets, public committee) versus here (stake, binomial,
private until reveal).

## Deliverables

`agreementiroh/{doc.go, params.go, sortition.go, message.go, ba.go,
block.go, certificate.go, node.go, ledger.go, *_test.go, example_test.go,
README.md, go.mod}`, `agreementiroh/cmd/agreement-iroh`,
`./agreementiroh` in the repository `go.work` (local, gitignored) and
README table. `go vet ./...` and `go test ./...` pass from the module
directory.
