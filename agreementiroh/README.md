# agreementiroh

A toy [Algorand](https://algorandcom.cdn.prismic.io/algorandcom%2Fece77f38-75b3-44de-bc7f-805f0e53a8d9_theoretical.pdf)
over iroh: stake-weighted VRF sortition draws a committee, the committee
runs BA⋆ over iroh-gossip, and the block it agrees on is a
[`tlogiroh`](../tlogiroh) checkpoint. The log has no operator.

Every other log in this repository has one writer that decides the next
checkpoint. `sumdbiroh/DESIGN.md` argues that writing cannot be
distributed; `frostiroh` plans to distribute the operator's *key*. This
experiment distributes the *decision*. A checkpoint here carries no
operator signature: its authority is a `Certificate`, the set of
final-step committee votes for the block, which anyone can check against
the genesis stake table.

Two things were under test:

- whether the paper's protocol states compactly in Go over
  [`github.com/tmc/vrf`](https://github.com/tmc/vrf) and go-iroh. It
  does: sortition is 60 lines, reduction 25, BinaryBA⋆ 80.
- whether iroh-gossip is a workable substrate for consensus traffic —
  many small messages a second, order irrelevant, deduplication
  essential. It is; the numbers are below.

## Protocol

Per round, with the paper's algorithm numbers:

1. **Proposal.** Proposer sortition (τ=3). Winners gossip a `Proposal`
   and the `Block` it names; nodes keep the lowest priority they see.
2. **Reduction** (Algorithm 6). Two committee votes reduce agreement on
   an arbitrary block to agreement between one block and `empty(r)`.
3. **BinaryBA⋆** (Algorithm 7). Up to `MaxSteps` steps of three
   sub-steps: vote for the block, vote for the empty block, flip the
   common coin.
4. **Final or tentative** (Algorithm 8). A block is final when the
   final-step votes reach `TFinal·τ`. Otherwise it is tentative: the node
   extends its chain but does not report the block as final until a later
   final block builds on it, which `VerifyChain` checks.

Sortition is the paper's Algorithm 1 with exact binomial arithmetic over
`math/big` rationals, so every node computes the same `j` from the same
64-byte VRF output. The VRF key is the iroh endpoint key: RFC 9381's
ECVRF-EDWARDS25519-SHA512-ELL2 keygen is Ed25519 keygen over the same
seed, so an endpoint id *is* a VRF public key and a vote proves its own
weight to anyone who knows who sent it. `sortitioniroh` derives its keys
the same way.

All message kinds share one gossip topic behind a one-byte prefix.
Everything is verified before it is counted or relayed.

## Use

```sh
agreement-iroh key -file n1.key                       # prints the account id
agreement-iroh genesis -name log -stake "id=100,id=100,id=100" -o genesis.json
agreement-iroh node -genesis genesis.json -key n1.key -listen 127.0.0.1:8801
agreement-iroh node -genesis genesis.json -key n2.key -listen 127.0.0.1:8802 -bootstrap "id@127.0.0.1:port"
agreement-iroh submit -node http://127.0.0.1:8802 '{"hello":"log"}'
agreement-iroh watch  -node http://127.0.0.1:8801
agreement-iroh sim -nodes 10 -rounds 20 -partition 3s@r5 -byzantine 0.3
```

`node` serves `/genesis`, `/params`, `/head`, `/blocks` and `/submit`.
`watch` re-verifies every certificate itself from the wire encodings the
API hands it. `sim` runs the whole committee in one process over an
in-memory bus, which is also what `ba_test.go` uses: no sockets, the real
state machine.

In Go:

```go
tp, err := agreementiroh.GossipTransport(ctx, gossip, genesis, bootstrap)
node, err := agreementiroh.NewNode(secretKey, tp, blobStore, genesis, agreementiroh.DefaultParams())
go node.Run(ctx)

node.Submit(ctx, []byte(`{"artifact":"tool.wasm"}`))
block, cert, ok := node.Head()
err = agreementiroh.VerifyCertificate(genesis.Stake, params, cert, block.Hash())
entry, err := node.Client().Entry(ctx, 0) // tlogiroh inclusion proof
```

## Gossip statistics

From `TestNetworkAgreement`: ten nodes on loopback over real iroh-gossip,
twenty rounds, λ = 300 ms, entries submitted every 150 ms at rotating
nodes. All ten chains identical; 116 of 119 submitted entries committed; all
twenty blocks certified to a watching client; the log's tlogiroh client
proved inclusion of entry 0 against the certificate-backed checkpoint.

| measure | value |
|---|---|
| wall clock | 18.0 s for 20 rounds (~0.9 s/round) |
| attempts at binary agreement | 200 for 200 node-rounds: one per round |
| rounds final / tentative | 70 / 130 |
| application broadcasts | 1658 (8.3 per node-round) |
| application messages received | 13 374 |
| duplicates suppressed by the node | 0 (0.0%) |
| messages dropped by verification | 0 |
| votes counted | 12 249 |
| gossip wire messages received | 17 963 data, 16 152 control |

The finding is the pair of last two rows. **iroh-gossip's own
deduplication is complete: the application layer never saw a duplicate.**
A node's content-hash dedup, which exists because the protocol relies on
it, never fired once across 13 374 received messages — including the
committed-block announcements, which several nodes broadcast byte for
byte identically.

The redundancy is all below the application. 1658 broadcasts across ten
nodes need 14 922 deliveries at minimum; the wire carried 17 963 data
messages, about 1.2× that, which is the eager-push overhead PlumTree
trades for latency. Control traffic is of the same order as data traffic
(16 152 versus 17 963) at this message rate and membership size — for
consensus-shaped traffic, gossip's membership maintenance is not a
rounding error, it is half the budget.

The same run over the in-memory bus (`agreement-iroh sim`, which does no
deduplication at all) reports 200 duplicates in 6830 received messages,
3%: that is the traffic iroh-gossip removes for free.

Latency is the cost. λ = 100 ms, which the in-memory tests use happily,
puts loopback gossip into the coin-flip path: measured over five rounds,
132 attempts for 71 committed node-rounds, versus 50 for 50 at
λ = 300 ms. A step timeout
must exceed the two or three relay hops a PlumTree message takes.

`TestNetworkPartition` splits the committee in half for three seconds.
Neither half reaches the 68.5% threshold, so the chain stops (2 blocks
before, 2 during); after healing it resumes with one history and no fork.

## Tests

```
go test ./...        # 45 s with -race, network tests included
go test -short ./... # skips the loopback tests
```

`ba_test.go` drives the state machine over the in-memory bus. With three
of ten accounts (30% of stake) voting arbitrarily, safety and liveness
hold. With four of ten (40%), liveness is lost as the paper predicts: one
block in ten seconds against four in 1.5 s, and no final head at all,
while the honest nodes still agree on everything they did commit.

## Deviations from SPEC.md

**Constructor.** The spec's `NewNode(ep *iroh.Endpoint, g *gossip.Gossip,
store blobs.Store, ...)` became `NewNode(sk key.SecretKey, tp Transport,
store BlobStore, ...)`. A `Transport` interface keeps iroh out of the
protocol code, which is what lets `ba_test.go`, `Example` and the `sim`
command run the real state machine with no sockets;
`GossipTransport` supplies the iroh one. `BlobStore` exists because
`blobs.Store` only reads and a node must also store. `Run` is unchanged.

**Signatures.** `Sortition` returns an error, since `Prove` can fail.
`Blocks` takes a context so the iterator can be stopped. `Node.Client`
returns the client alone; its policy is built in `NewNode`, where the
error has somewhere to go.

**Certificates as cosignatures.** The spec asks for an adapter that turns
a certificate into cosignatures by a witness-shaped signer. Endpoint keys
are Ed25519 and could each sign the checkpoint note directly, but
`note` deduplicates signatures by key name and a K-of-N count cannot
carry a stake weight, so a per-voter projection would misstate the rule.
Instead a node that has run `VerifyCertificate` cosigns the checkpoint
with its own endpoint-derived note key, as a `tlogiroh.Witness` does.
`Node.Client` uses K=1, so the client trusts that one node's check;
`Policy(genesis, k)` builds stricter ones, and the certificate itself is
published for anyone who wants the real rule.

**Block seed proof.** `Block` carries a `SeedProof`. The spec's `Block`
has a `Seed` and no proof, and a seed nobody can verify is not a seed.

**Restart instead of halt.** The paper halts after `MaxSteps`
(`HangForever`). A node that halted could never rejoin after a partition,
which the partition test requires, so binary agreement restarts in a
disjoint step space instead. Attempts are numbered so a node never votes
twice at one step, which is what would break safety. A node follows a
later attempt once it has seen half a step threshold of verified weight
vote in it — a step number is chosen by whoever sends the vote, so
following the highest number seen would let one account drag the whole
committee wherever it liked — and attempts are capped so the step space
cannot be exhausted.

**Certificate seeds.** `Certificate` carries the seed its votes were drawn
against, and that field is a claim, not evidence: sortition is a function
of the seed, so a verifier that takes it on trust can be handed a seed
searched for until the attacker's own accounts make a committee.
`VerifyCertificate` says so and leaves the check to its caller; `Node`
compares against the seed of the block it is extending, and `VerifyChain`
derives it from the chain, which is why it takes the genesis and refuses
a one-block run that does not start at round one.

**Buffering, not dropping.** The spec drops messages for the wrong round.
Messages for *later* rounds are held here instead, bounded; a node that
discarded them could never catch up to a committee that had moved on.

**Block delivery.** Committed blocks are gossiped with the entries they
commit whether the round was final or tentative, and a node that agreed
on a block it does not hold asks for it (`kindWant`). Agreement can
settle on a block whose bytes were lost, and one lost message must not
strand a node in a round forever.

**Genesis.** `Genesis` is a name and a stake table; the round-one seed is
derived from its hash rather than carried, so a genesis file is exactly
the stake table.

**Partition mechanism.** `TestNetworkPartition` splits the committee by
moving each half onto a gossip topic of its own rather than by closing
connections. The halves then share no overlay, which is what a severed
link amounts to, and it is deterministic.

**Committee size in adversary tests.** τ=20 cannot separate 70% honest
stake from a 68.5% threshold: the margin is 1.5% and the standard
deviation is 22%. The Byzantine tests widen τ to 200 so they measure the
protocol rather than the variance of a small sample. Everything else uses
the spec's τ=20.

**Extra files.** `wire.go` (encoding helpers), `transport.go`
(`Transport`, `GossipTransport`, `MemoryBus`, `ArbitraryVotes`) and
`cluster_test.go` are beyond the spec's file list. `VerifyChain` was
added for the tentative-block rule, which `VerifyCertificate` alone
cannot express. `agreement-iroh key` was added because a genesis stake
table is written in endpoint ids and there must be a way to make one.

**Module resolution.** `tlogiroh` has no published version, so `go.mod`
carries `replace github.com/tmc/go-iroh-experiments/tlogiroh =>
../tlogiroh`, a path that is stable inside this repository.
`github.com/tmc/vrf` is likewise unpublished and is resolved through the
repository `go.work`, the way `x402iroh` resolves `x402`.

## Non-goals

No transactions, balances, stake transfers or block rewards; the stake
table is fixed. No persistence: ledgers are in memory. No catch-up beyond
taking the certified blocks peers gossip. No performance claim: committee
sizes are two orders of magnitude below the paper's, and exact binomial
sortition is O(w) big-rational operations per draw, so stakes must stay
small. The paper's network-level assumptions are not modeled. See
`doc.go`.
