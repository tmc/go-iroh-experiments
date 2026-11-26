// Package sortitioniroh draws verifiable committees over iroh.
//
// Every K-of-N in the sibling experiments — tlogiroh witnesses, notaries,
// reviewers, replay witnesses — is a hand-written list of keys. This package
// replaces that list with a lottery anyone can recompute: an enrolled roster,
// a per-epoch beacon whose randomness no single member controls, and a
// deterministic draw over the beacon's seed. Nobody coordinates the draw, and
// running many endpoints buys nothing, because eligibility is the roster.
//
// # The beacon
//
// Each epoch runs in four steps.
//
// The roster authority writes a signed [EpochHeader] naming the epoch, the
// roster digest, the beacon, the suite, a deadline, and an optional anchor.
// Enrolling endpoints and choosing when an epoch opens are the authority's
// only powers; it contributes no randomness.
//
// Each roster member computes a VRF proof over the epoch's [BeaconContext],
// wraps it in a signed [MemberOutput], and broadcasts it on the beacon's
// gossip topic, [TopicID]. The VRF is RFC 9381
// ECVRF-EDWARDS25519-SHA512-ELL2 keyed by the member's own iroh endpoint key:
// [VRFKey] derives the VRF key from the endpoint secret key, and the public
// half is the endpoint's ed25519 public key, so an endpoint id is also its
// verification key and there is no key registration.
//
// Every peer runs a [Collector], which validates each output and records
// equivocations, and at the deadline finalizes a [Transcript] giving every
// roster member a status: published, withheld, equivocated, or invalid.
// Finalization is deterministic given the same set of outputs: peers that saw
// the same deliveries agree on the seed and on [Transcript.EpochDigest], and
// differ only in who signed. Comparing epoch digests over gossip detects a
// partition, not an attack: every output carries its own proof.
//
// The transcript's [Seed] is the beacon output. [Select] draws a committee
// from it by giving each candidate one equal ticket, permuting by the tickets,
// and taking the first Required. [Node.Committee] is the usual entry point,
// and [WitnessPolicy] turns a draw into a [tlogiroh.Policy] whose witness set
// is the committee rather than a fixed list.
//
// # The anchor
//
// A member can withhold its output after seeing everyone else's and so choose
// between two seeds. The version-2 [Transcript] field Anchor closes that: the
// epoch header pins the hash of the latest witnessed tlogiroh checkpoint, the
// transcript commits to it before the seed is taken, and the seed mixes it in.
// A withholder can then delay an epoch but not steer it.
//
// Version 2 is also what keeps the seed independent of the finalizer, so this
// package produces it and reads version 1 rather than writing it. A version-1
// transcript has no anchor and encodes exactly as the reference implementation
// does, which is what makes its vectors reproducible here.
//
// # Compatibility
//
// The record encodings, domain strings, and seed derivation are those of
// mlx-go-ccl/mgccl/sortition, reimplemented here rather than imported, so a
// transcript produced by either implementation verifies in the other.
// testdata/v1.txtar holds that implementation's vectors and the tests
// reproduce its digests. Where the reference ties a type to its own packages,
// this package substitutes an iroh-native one: a member is an endpoint id
// ([NodeID]), and eligibility is a signed roster in an iroh doc rather than an
// attestation registry.
//
// # Alternatives and non-goals
//
// This package implements the roster-VRF beacon, in which every member
// publishes and the committee is known before it acts. That is what witnesses
// and reviewers need, since they must be reachable. The alternative is
// self-selection in the Algorand style: each member privately compares its own
// VRF output against a threshold and reveals only if it was chosen, which
// hides the committee until it speaks. That suits roles that act by
// broadcasting rather than by being called, and it is not implemented here.
//
// Also out of scope, and not implemented: weighted tickets (every member has
// weight 1, one endpoint one ticket), threshold beacons where a quorum
// produces a single output, multi-authority or delegated rosters, and any
// stake, payment, or slashing semantics.
package sortitioniroh
