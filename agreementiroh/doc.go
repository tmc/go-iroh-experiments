// Package agreementiroh runs Algorand's BA⋆ agreement over iroh-gossip to
// finalize a transparency log with no operator.
//
// Every other log in go-iroh-experiments has a single writer that decides
// what the next checkpoint is. Here a committee decides. Each round, a
// stake-weighted cryptographic sortition draws a handful of block proposers
// and a committee of voters; the committee runs the reduction and binary
// agreement of Gilad et al., "Algorand: Scaling Byzantine Agreements for
// Cryptocurrencies" (SOSP 2017), and the block it agrees on is a
// [github.com/tmc/go-iroh-experiments/tlogiroh] checkpoint. The checkpoint
// carries no operator signature: its authority is the Certificate of
// final-step votes for the block, which [VerifyCertificate] checks against
// the genesis stake table.
//
// # Sortition
//
// [Sortition] is the paper's Algorithm 1. An account draws a VRF output
// over the round seed, its role, the round and the step, and reads the
// output as a binary fraction to select j of its w stake units for a
// committee of expected size τ. [VerifySort] recomputes j from the proof,
// so a vote proves its own weight. The VRF key is the account's iroh
// endpoint key: RFC 9381's ECVRF-EDWARDS25519-SHA512-ELL2 key generation is
// Ed25519 key generation, so an endpoint id is a VRF public key
// ([VRFKey]).
//
// The seed of round r+1 is the VRF output the round's proposer draws over
// the seed of round r; a round that finalizes the empty block falls back to
// a hash of the previous seed.
//
// # Protocol
//
// One round, with the paper's algorithm numbers:
//
//   - Proposal. Proposer sortition; winners gossip a [Proposal] and the
//     [Block] it names. Nodes keep the lowest priority they see.
//   - Reduction (Algorithm 6). Two committee votes reduce agreement on an
//     arbitrary block to agreement between one block and the empty block.
//   - BinaryBA⋆ (Algorithm 7). Up to Params.MaxSteps steps of three
//     sub-steps: vote for the block, vote for the empty block, flip the
//     common coin.
//   - Final or tentative (Algorithm 8). A block is final when the
//     final-step votes reach TFinal·τ. Otherwise it is tentative: the node
//     extends its chain but does not report the block as final until a
//     later final block builds on it.
//
// Messages travel on one gossip topic behind a one-byte kind prefix
// ([TopicID]). Every message is verified before it is counted or relayed;
// messages from unstaked accounts, with bad proofs, or for the wrong round
// are dropped. Messages for a round the node has not reached yet are held,
// not dropped, because a node that discarded them could never catch up.
//
// # Blocks are checkpoints
//
// A [Block] commits a list of entry blob hashes and carries the C2SP
// checkpoint text of the tree after appending them, with origin
// Genesis.Origin. Every node keeps its own tree with tlogiroh machinery, so
// every node computes the same checkpoint for the same history and a node
// refuses to vote for a block whose checkpoint does not match what it
// computes.
//
// tlogiroh clients understand an operator signature and K witness
// cosignatures, not stake-weighted certificates. [SignCheckpoint] and
// [Policy] bridge the two: the log key is derived from the genesis, so
// every node produces the same checkpoint note and that signature carries
// no authority; a node that has checked a certificate cosigns with its own
// endpoint key, as a tlogiroh witness would. [Node.Client] returns a client
// with K=1, which trusts one node's check. [VerifyCertificate] over the
// published certificate is the authoritative rule.
//
// # Relation to sortitioniroh
//
// sortitioniroh draws a committee from a roster: one ticket per member,
// every ticket equal, and the committee is public once the roster is. Here
// the draw is over stake, so an account with more units is selected more
// often and can be selected several times over, and membership is private
// until the account reveals it by voting. That privacy is the point of the
// paper's design: an adversary cannot find the committee to attack it
// before it has already spoken.
//
// # Non-goals
//
// This is a toy. There are no transactions, no balances, no stake
// transfers, and no block rewards: the genesis stake table is fixed for the
// life of the log. There is no economic model and no performance claim; the
// committee sizes are two orders of magnitude below the paper's and the
// exact binomial arithmetic is O(w) big-rational operations per draw, so
// stakes must stay small.
//
// The paper's network-level assumptions are not modeled: this package
// assumes iroh-gossip delivers, and it makes no claim about an adversary
// that controls the overlay. Ledgers are in memory and do not survive a
// restart.
//
// There is no state sync. A node keeps the messages of the next few
// rounds and takes the certified blocks its peers gossip, which is enough
// to rejoin after a short partition; a node that fell further behind than
// that cannot catch up, and must start again from the genesis.
//
// Two deliberate departures from the paper are documented in the README:
// binary agreement restarts in a fresh step space instead of halting after
// MaxSteps, and a block carries the proof of the seed it draws.
package agreementiroh
