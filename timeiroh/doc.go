// Package timeiroh provides witnessed wall time and a verifiable ordering
// clock over iroh gossip.
//
// Transparency logs freeze quietly. A tlogiroh checkpoint carries no
// timestamp, so a stalled or hostile operator can serve a stale tree head
// forever and no signature check notices. timeiroh answers with two
// independent clocks and a way to pin one to the other.
//
// # Witnessed wall time
//
// A witness signs a [Timestamp]: the statement that its clock read T when
// it saw a nonce. A client that supplies a fresh random nonce and collects
// K such signatures whose times agree within a spread bound holds a
// [Proof] that time is at least the earliest of them and that the reading
// was taken after the nonce was created. Without a nonce a timestamp still
// proves that time is at least T, which is all an age bound needs, so
// witnesses also publish unsolicited timestamps every [DefaultInterval]
// for passive observers.
//
// A witness also cosigns checkpoints. [Witness.Cosign] appends a C2SP
// cosignature/v1 signature line (https://c2sp.org/tlog-cosignature) to a
// signed note, carrying the witness clock reading alongside the signature.
// [Age] reports how old a cosigned checkpoint is as of the K-th newest
// witness timestamp, and [Fresh] turns that into the check a tlogiroh
// client runs before accepting an update:
//
//	fresh := timeiroh.Fresh(witnesses, 2, time.Hour)
//	if err := fresh(msg); err != nil {
//		return err
//	}
//	head, err := client.Update(ctx, msg)
//
// Cosignature verifiers are ordinary [golang.org/x/mod/sumdb/note]
// verifiers ([NewVerifier]), so they can be handed to
// tlogiroh.NewPolicy unchanged.
//
// # Ordering
//
// A [Ticker] runs Solana's Proof of History hash chain: tick zero is
// SHA-256 of a genesis value and each later tick is SHA-256 of the tick
// before it, with an event mixed in when one is recorded. Because every
// tick depends on the one before it, N ticks cost N sequential hash
// evaluations on any machine, so a position in the chain is evidence that
// sequential work was done. [Ticker.Record] mixes an event in and returns
// its [Entry]; the index order of two recorded events is provable to
// anyone holding the chain between them, and [VerifySegment] and
// [VerifyChain] do the rehashing, the latter in parallel across recorded
// entries.
//
// # Pinning
//
// A running ticker records the witnessed timestamps it hears as chain
// events. [Locate] then answers the question the two halves were built
// for: the event at index i lies between two witnessed times, and at least
// i minus a sequential hashes were computed after the earlier one. A
// ticker that lies about wall time is caught by the witness signatures and
// a ticker that skips ticks cannot produce a chain that rehashes; the only
// cheat left is running slower than it could, which loosens the bound in
// the safe direction.
//
// # Non-goals
//
// Clock synchronization: a witness reports its own clock and nothing
// disciplines it. A witness whose readings sit outside the spread of the
// others is excluded from a proof by [Client.Now] and is a matter for
// operators, not for this package.
//
// Wire compatibility with NTP or Roughtime: the freshness argument is
// Roughtime's, the encoding is not.
//
// Witness membership: the witness set is a list the caller supplies.
// Admission, rotation, and sampling belong to a separate experiment.
//
// Solana beyond the hash chain: no leader schedule, no slots, no votes.
//
// Bounded storage: a ticker keeps every entry it records in memory and a
// verifier keeps every entry it receives. Pruning a chain, and serving the
// pruned part on request, is left out.
//
// Tick rate as a clock: [Calibrate] measures how fast this machine hashes,
// which bounds elapsed work, not elapsed time. A faster machine can only
// shorten the lower bound the chain proves, never lengthen it. Witnessed
// timestamps are the only wall clock here.
package timeiroh
