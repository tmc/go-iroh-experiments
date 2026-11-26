# bountyiroh

`bountyiroh` defines the generic signed, content-addressed contract and event
vocabulary for public research bounties. It has no network service and no
dependency on the other experiment modules. Specialized bounties can import
these records without putting their application-specific policy in this root
package.

An offer fixes:

- a solution, verification sub-bounty, or trace-disclosure kind
- an optional parent bounty and exact challenge or subject artifact digest
- a deadline and reward promise
- immutable procedure and harness references
- an independent principal and failure-domain threshold
- disclosure terms and mandatory separation of evaluation and payout duties

Descriptions and terms are untrusted data. They must be displayed or quoted as
data, never installed into a system prompt or executed as agent, shell, or tool
instructions. Named solution and evidence artifacts remain untrusted even when
their digest matches. Exact procedure and harness references prevent later
substitution; they do not establish that either is safe. Local admission policy
must approve them before an evaluator retrieves artifacts into a sandbox with
no ambient credentials, secrets, or unrestricted tools.

## Records

Records form an append-only graph. An offer is sequence zero. Later records
name their predecessor by `RecordID` and carry one of:

- submission commitment
- submission reveal
- evaluation
- payout authorization
- trace disclosure

All records use canonical JSON, canonical `sha256:` references, payload-size
limits, and domain-separated Ed25519 signatures. Verification requires an
expected public key. The self-declared key in a payload is never accepted as a
trust root.

A commitment binds the offer, producer, solution, evidence, and nonce without
publishing artifact bytes. `CheckNext` enforces graph links, transitions, and
the deadline for commitments, reveals, and evaluations. `CheckAcceptance`
requires locally authoritative principal and failure-domain assignments;
self-declared independence does not count. `CheckPayout` requires the offer
sponsor's authorization and checks every named evaluation. Callers must first
use `Verify` with an expected public key for every record passed to these
semantic checks.

## Rewards and trace views

An `EscrowEvidenceRef` is optional. Its absence means the reward promise is
unverified. Its presence means only that escrow evidence was referenced; the
package deliberately does not describe either case as funded. Consumers must
verify the evidence with the named escrow system.

A trace-disclosure record binds preview, original, and delivered-view hashes to
a pseudonymous buyer key, declared purpose, immutable use terms, watermark
scheme, and payment receipt reference. Purpose restrictions and watermarks can
support accountability. They cannot prevent a buyer from retaining, copying,
or reusing plaintext after an ordinary download. Stronger enforcement requires
a controlled viewer, trusted execution, or never disclosing plaintext.

Run the checks with:

```sh
GOWORK=off go test ./...
GOWORK=off go vet ./...
```
