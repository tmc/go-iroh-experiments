// Package notaryiroh replicates the macOS software-trust pipeline as a
// peer-to-peer system over iroh.
//
// Apple's pipeline is a chain of tools ending at one vendor's servers:
// codesign produces a code directory hash, notarytool submits it to Apple's
// notary service, stapler attaches the ticket the service issues, and
// Gatekeeper checks signature, ticket, and revocation before an app runs.
// This package keeps the roles and replaces the single trusted service with
// K independent notaries whose decisions are recorded in a
// [github.com/tmc/go-iroh-experiments/tlogiroh] transparency log.
//
// # Roles
//
// A developer computes an [Identity] for a file with [ReadIdentity], signs
// it with [Sign], and broadcasts a [Submission] on the submission gossip
// topic. Each notary fetches the submitted blob, runs a [Scanner], and
// broadcasts a signed [Verdict]. The log [Operator] appends every valid
// record it hears and publishes a new checkpoint. A developer whose cdhash
// has collected K allow verdicts builds a [Ticket] from a [Mirror] of the
// log; an assessor checks that ticket with an [Assessor] configured by a
// [Policy]. Any notary may later broadcast a [Revocation], which reaches
// assessors through the log and through the revocation gossip flood.
//
// The operator only appends. It cannot make a submission trusted, because
// trust requires notary signatures inside the entries, and an assessor
// re-verifies every signature it reads rather than relying on the
// operator's admission checks.
//
// # Apple tools and their counterparts
//
// Each Apple tool has one counterpart here, exposed as a subcommand of
// cmd/notary-iroh:
//
//	codesign             notary-iroh codesign: computes the cdhash of a
//	                     Mach-O from its CodeDirectory exactly as Apple
//	                     does, then writes the experiment's own detached
//	                     ed25519 Signature as <name>.sig. Apple's CMS
//	                     signature is read, never created.
//	notarytool submit    notary-iroh notarize: broadcasts a Submission to
//	                     the notary swarm and waits for K allow verdicts to
//	                     appear in the log, then builds a Ticket.
//	Apple notary service notary-iroh notary: one of N independent notaries.
//	                     A ticket needs K of them, not one vendor.
//	stapler staple       notary-iroh staple: writes the ticket to
//	                     <name>.ticket beside the file.
//	spctl --assess       notary-iroh assess: recomputes the identity,
//	                     verifies the developer signature, the log
//	                     checkpoint, the inclusion proofs, the K notary
//	                     verdicts, and the absence of a revocation,
//	                     printing one line per check.
//	XProtect updates     notary-iroh revoke: a notary floods a signed
//	                     Revocation, which also enters the log.
//	syspolicy database   the Policy file plus the assessor's stored head.
//
// # Non-goals
//
// Tickets live in a sidecar file: this package does not staple into Apple's
// CodeResources or the LC_CODE_SIGNATURE blob, and does not create CMS
// signatures. Entitlements, TCC, MDM, and Endpoint Security are out of
// scope, as is enforcement at exec time — assessment is advisory. The
// built-in [BlobScanner] is not malware analysis; [Scanner] is the seam
// where real analysis would go. Freshness is bounded only by how recently
// the assessor last accepted a checkpoint (Policy.MaxAge), the freshness
// gap tlogiroh documents: checkpoints carry no timestamp.
package notaryiroh
