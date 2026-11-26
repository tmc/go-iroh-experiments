# timeiroh

`timeiroh` gives a go-iroh swarm two clocks that no single party controls,
and pins one to the other.

A `tlogiroh` checkpoint carries no timestamp, so a stalled or hostile
operator can serve a stale tree head forever and every signature still
checks out. That is the freeze attack, and it is the open problem
`sumdbiroh/DESIGN.md` names. Rekor answers it with witnesses whose
cosignatures carry a time. This module builds the same answer on gossip,
and adds an ordering clock that needs no signature at all.

**Witnessed wall time.** A witness signs `Timestamp{Witness, Time, Nonce,
Sig}`: its clock read T when it saw a nonce. A client that supplies a fresh
random nonce and collects K signatures agreeing within a spread bound holds
a proof that time is at least the earliest of them, taken after the nonce
was created — Roughtime's argument without Roughtime's servers. Witnesses
also publish unsolicited timestamps every 10 s, which bound time from below
for anyone listening.

**Cosigned checkpoints.** `Witness.Cosign` appends a C2SP
[`cosignature/v1`](https://c2sp.org/tlog-cosignature) line to a signed
note. `Age` reports how old a checkpoint is as of the K-th newest witness
timestamp, and `Fresh(witnesses, k, maxAge)` is the check a log client runs
before `Update`:

```go
fresh := timeiroh.Fresh(witnesses, 2, time.Hour)
if err := fresh(msg); err != nil {
	return err
}
head, err := client.Update(ctx, msg)
```

Cosignature verifiers are ordinary `sumdb/note` verifiers, so
`tlogiroh.NewPolicy` takes them as witnesses unchanged. The encoding is
byte-identical to the one `sigstoreiroh` implements: `TestCosignatureGolden`
pins a signature the two modules produce independently, and each opens the
other's notes.

**Ordering.** `Ticker` runs Solana's Proof of History hash chain — tick zero
is SHA-256 of a genesis value, each later tick is SHA-256 of the one before,
with an event mixed in when one is recorded. Reaching index N costs N
sequential hash evaluations on any machine, so a position is evidence of
sequential work. `Record` returns an event's position, `VerifySegment` and
`VerifyChain` rehash, and a long history verifies in parallel by splitting
on recorded entries.

**Pinning.** A running ticker records the witnessed timestamps it hears as
chain events. `Locate(chain, timestamps, i)` then says: the event at index i
lies between two witnessed times, and at least i − a sequential hashes were
computed after the earlier one. A ticker that lies about wall time is caught
by the witness signatures; one that skips ticks cannot produce a chain that
rehashes; the only cheat left is running slower than it could, which loosens
the bound in the safe direction.

Run the whole flow — three witnesses, a ticker, a client, a cosigned
`tlogiroh` checkpoint, and a freshness check that accepts and then rejects
as the clock moves — with:

```sh
go test -run TestNetworkWitnessedTime -v
```

## Measured hash rate

```
$ time-iroh calibrate -n 20000000
22131221 ticks/s (20000000 ticks)
a chain of 20000000 ticks is at least 904ms of sequential work on this machine
```

22.1M ticks/s on an Apple M4 Max (macOS 26.6.2, Go 1.27, darwin/arm64),
using the hardware SHA-256 instructions; three runs agreed within 2%. A
million ticks is about 45 ms of sequential work here.

That number bounds work, not time. A faster machine can only shorten the
lower bound a chain proves, never lengthen it, so the ticker's rate is not
a clock and must not be read as one — witnessed timestamps are the only
wall clock in this module. The rate does set the useful batch size: at 22M
ticks/s the spec's 4096-tick batch records an entry every 0.2 ms, which no
gossip topic should carry, so `time-iroh tick` calibrates and records about
ten entries a second instead.

## cmd/time-iroh

```sh
# terminal 1: a witness; prints its id, its cosignature key, and a ticket
time-iroh witness -key w1.key -service demo -bind 127.0.0.1:41871

# terminal 2: a second witness, bootstrapping from the first
time-iroh witness -key w2.key -service demo -bind 127.0.0.1:41872 -ticket <ticket>

# a nonce round trip needing both
time-iroh now -ticket <ticket> -witness <id1>,<id2> -k 2 -service demo

# the age of a cosigned checkpoint, by the local clock and by witnessed time
time-iroh age -witness <id1>,<id2> -k 2 -ticket <ticket> checkpoint.note

# a Proof of History ticker pinned by the witnesses on the topic
time-iroh tick -key t1.key -ticket <ticket> -service demo

# the wall-time interval a chain position falls in
time-iroh locate -ticket <ticket> -witness <id1>,<id2> -service demo <index>

time-iroh calibrate
```

Every role on a service joins one gossip topic derived from the service
name, so `-service` must match across processes. `locate` follows segments
from the moment it joins, so the index it is asked about must be one the
ticker has not yet passed.

## Deviations from SPEC.md

- **A witness is one endpoint key in two roles.** The spec gives timestamps
  a `key.EndpointID` and cosignatures a note key without saying how one
  becomes the other. A witness cosigns under the note key name
  `timeiroh/<hex endpoint id>` with the same Ed25519 key, so a verifier
  holding only the endpoint id can reconstruct the verifier key
  (`KeyName`, `VerifierKey`, `NewVerifier`).
- **`Witness.Cosign` returns the whole cosigned note**, not the bare
  signature line the spec's API comment names. That is what `Age`, `Fresh`,
  and `tlogiroh.Policy.Open` consume, and it is what lets witnesses cosign
  in sequence without losing each other's signatures.
- **`Segment` carries the ticker's endpoint id.** The spec's field list has
  `Sig` with no signer; a signature is unverifiable without one.
- **Segments are sized to the gossip frame.** The default frame body is
  4096 bytes, so a publishing round emits as many segments as the backlog
  needs rather than one. `TestSegmentsFitGossipFrame` covers it.
- **`Calibrate(n)` is a package function** taking a tick count, not a
  method on anything; the spec lists a bare `Calibrate()`. A batch of 4096
  ticks is far too short to measure on a modern machine.
- **`Fresh` compares against `time.Now`** through an unexported package
  variable that tests replace, which is how `network_test.go` moves every
  clock ten seconds on. The spec's prose `Fresh(policy, maxAge)` was
  superseded by its own API block's `Fresh(witnesses, k, maxAge)`.
- **Additions to the API block**, all in service of the roles above:
  `Witness.ID`, `Witness.Timestamp`, `Timestamp.At`, `Proof.Verify`,
  `Cosignatures`, `Ticker.ID`, `Ticker.Genesis`, `Ticker.Head`,
  `Ticker.Chain`, `Segment.VerifySignature`, `Segments`, `VerifyChain`,
  and `Pins`, which turns a chain into the `timestamps` argument `Locate`
  takes.
- **`time-iroh age` does not require `-ticket`.** The cosigned checkpoint
  carries the timestamps, so the age is a local computation. Given a ticket
  the command additionally reports the age against a witnessed lower bound,
  for a host that does not trust its own clock.
- **`time-iroh tick -batch` defaults to a calibrated value**, not 4096; see
  the hash rate above.
- **`client_test.go` drives the K-of-N and spread logic with injected
  timestamps** from three witnesses on injected clocks, rather than three
  live witnesses. The live three-witness path is `network_test.go`, which
  covers the nonce round trip over real endpoints.
- **`network_test.go` runs the `tlogiroh` operator in process.** Cosigning
  needs only the signed note, so the test spends its endpoints on the five
  timeiroh roles rather than on doc and blob replication `tlogiroh` already
  tests.
- **The Rekor fixture is checked structurally.** `testdata/rekor-checkpoint.txt`
  is a real cosigned checkpoint from `https://log2025-1.rekor.sigstore.dev/checkpoint`,
  fetched 2026-09-02, carrying one log signature and three witness
  cosignatures. Its witnesses publish no key material this module can
  fetch, so the test decodes the signatures, checks their length and
  timestamps, and says plainly that verification was skipped.
- **`go.mod` carries a relative `replace` for `tlogiroh`.** The sibling
  module has no published tag, so that is how a module in this repository
  depends on another.

## Non-goals

Clock synchronization (a witness reports its own clock; one sitting outside
the spread is excluded from a proof and reported, not disciplined), NTP or
Roughtime wire compatibility, witness membership rules, anything from Solana
beyond the hash chain, and any claim that tick rate measures time. See
`doc.go`.
