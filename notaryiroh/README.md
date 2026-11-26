# notaryiroh

`notaryiroh` replicates the macOS software-trust pipeline — `codesign`,
`notarytool`, `stapler`, Gatekeeper, and revocation — as a peer-to-peer
system over go-iroh, in pure Go, on any OS.

Apple's pipeline ends at one vendor's servers: `notarytool` asks Apple, and
Gatekeeper believes the ticket Apple issued. Here the notary is a set of N
independent parties, a ticket is valid only when K of them have recorded
`allow` for a cdhash in a [`tlogiroh`](../tlogiroh) transparency log, and
every assessor re-verifies the signatures inside the log entries rather
than trusting the log operator. Tickets are self-verifying blobs any peer
can serve, and revocation propagates by gossip.

The point is the trust architecture. Bit-compatibility with Apple stops at
reading real signed binaries: the cdhash of a Mach-O is the SHA-256 of its
CodeDirectory blob, computed exactly as Apple computes it, so
`notary-iroh codesign /bin/ls` prints the hash `codesign -dvvv /bin/ls`
reports.

## Apple tools and their counterparts

| Apple | notaryiroh | difference |
|---|---|---|
| `codesign` | `notary-iroh codesign` | same cdhash, from `debug/macho` and the `cs_blobs.h` layout; the detached signature is ed25519 over `(cdhash, identifier)`, not CMS |
| `notarytool submit` | `notary-iroh notarize` | broadcasts a `Submission` to the swarm and waits for the log to record K allow verdicts |
| Apple's notary service | `notary-iroh notary` | one of N independent notaries; each runs a `Scanner` and signs a `Verdict` |
| `stapler staple` | `notary-iroh staple` | writes `<file>.ticket` beside the file, never into `CodeResources` or `LC_CODE_SIGNATURE` |
| `spctl --assess` | `notary-iroh assess` | six checks, one printed line each; entirely offline given a ticket and a policy |
| XProtect definition updates | `notary-iroh revoke` | a notary floods a signed `Revocation`, which also enters the log |
| the notarization ticket | `Ticket` | a signed log checkpoint, the submission, K verdicts, and an inclusion proof per entry |
| Apple's notary log | `tlogiroh` | append-only, witness-cosigned, publicly auditable, no single operator to trust |
| the system policy database | the policy file plus the assessor's stored head | a text file of keys and thresholds |

## Assessment

`assess` applies six rules in order and stops at the first failure:

1. the file's identity, recomputed locally, matches the ticket's cdhash
2. the developer signature in `<file>.sig` verifies over that identity and
   names the same developer as the submission
3. the ticket's checkpoint verifies under the policy (operator key, K
   witness cosignatures) and does not disagree with the assessor's stored
   head
4. every ticket entry's inclusion proof verifies against that checkpoint
5. K distinct configured notaries recorded `allow` for the cdhash
6. no configured notary has revoked it

Only rule 6 needs anything current. A stapled ticket stays valid as the log
grows; what a stale ticket cannot do is hide a revocation, because
revocations are checked against the assessor's own view of the log, learned
by tailing it (`Mirror.Watch`) and from the revocation gossip flood. A
revocation from either path wins regardless of ticket age.

## Policy

```
origin     example.org/notary       # log origin
operator   <note verifier key>      # who signs checkpoints
witness    <note verifier key>      # repeatable
witness-k  1                        # cosignatures a checkpoint needs
notary     <hex ed25519 public key> # repeatable
notary-k   2                        # allow verdicts a ticket needs
max-age    24                       # hours the assessor's view may be stale; 0 disables
```

## cmd/notary-iroh

```sh
# terminal 1: keys, then the log
notary-iroh keygen -key n1.key      # prints the notary public key
notary-iroh keygen -key n2.key
notary-iroh operator -origin example.org/notary -policy policy.txt \
    -ticket-file ticket.txt -notary <pub1> -notary <pub2> -notary-k 2

# terminals 2 and 3: two independent notaries
notary-iroh notary -ticket "$(cat ticket.txt)" -policy policy.txt -key n1.key
notary-iroh notary -ticket "$(cat ticket.txt)" -policy policy.txt -key n2.key

# terminal 4: the developer
notary-iroh codesign -key dev.key ./tool
notary-iroh notarize -ticket "$(cat ticket.txt)" -policy policy.txt -key dev.key ./tool
notary-iroh staple ./tool

# any machine with the policy: Gatekeeper
notary-iroh assess -ticket "$(cat ticket.txt)" -policy policy.txt -head head.note ./tool

# a notary withdraws trust; the next assess fails
notary-iroh revoke -ticket "$(cat ticket.txt)" -policy policy.txt -key n1.key <cdhash>
```

`notary-iroh log -ticket ... -policy ...` tails the log. `notarize -serve
<d>` keeps offering the issued ticket on the per-cdhash gossip topic, so an
assessor with no stapled copy can fetch it.

Run the whole flow as a test:

```sh
go test -run TestNetworkNotarizeAssessRevoke -v   # operator, 2 notaries, witness, developer, assessor
go test -run TestCLI -v ./cmd/notary-iroh         # the same flow through the subcommands
```

## Non-goals

Stapling into `CodeResources` or the `LC_CODE_SIGNATURE` blob, CMS
signature creation, entitlements, TCC, MDM, Endpoint Security, real malware
analysis (`Scanner` is the seam), and enforcement at exec time. See
`doc.go`.

## Deviations from SPEC.md

- **Rollback rule for tickets.** The spec asks that a ticket's checkpoint
  be "not older than the assessor's stored head". Taken literally, every
  stapled ticket would expire the moment the log grew by one entry, which
  is not how a stapled ticket behaves. `assess` instead refuses a
  checkpoint that *disagrees* with the stored head at the same tree size —
  the split view that actually indicates an attack — and relies on the live
  revocation check for freshness. `Policy.MaxAge` bounds how stale the
  assessor's own view of the log may be.
- **`Mirror`.** The spec does not name a type for "the reader that can
  issue tickets". `tlogiroh` exposes no way to build an inclusion proof
  (`Source`'s tile access is unexported), so `Mirror` keeps every entry the
  log's head covers, recomputes the Merkle hashes itself, checks the
  recomputed tree hash against the head the client accepted, and proves
  from those. This also gives the assessor its way of tailing the log for
  revocations. It lives in `mirror.go`, alongside the files the spec lists.
- **Blob location.** A `Submission` records only the blob hash, as
  specified. The gossip announcement carries an iroh blobs ticket beside
  the record so a notary knows where to fetch the bytes; the ticket is
  routing information and is never logged.
- **Extra subcommands.** The spec lists seven subcommands, all named after
  Apple tools. `keygen` and `operator` are added because the roles need
  keys and a log before any Apple-named tool can run.
- **`Policy` holds encoded note keys.** `note.Verifier` does not expose the
  key it was built from, so a policy holding `note.Verifier` values could
  not write back the file it was parsed from. `Policy.OperatorKey` and
  `Policy.WitnessKeys` are the encoded strings; `Policy.Log` turns them
  into the `tlogiroh.Policy` that opens checkpoints.
- **Re-announcement.** iroh-gossip deduplicates byte-identical messages, so
  a submission broadcast once never reaches a notary that joined later.
  `notarize` re-announces a freshly timestamped submission every
  `-resubmit` interval until the ticket appears; duplicate submissions in
  the log are harmless, since a ticket uses the first.
- **Freshness.** As in `tlogiroh`, checkpoints carry no timestamp, so
  `max-age` is measured against when the assessor last accepted a
  checkpoint, not against the checkpoint itself.
