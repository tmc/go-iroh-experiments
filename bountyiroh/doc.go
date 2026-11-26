// Package bountyiroh defines signed records for public research bounties.
//
// An offer commits to an exact challenge, acceptance procedure, harness,
// disclosure policy, deadline, and reward promise. A submission can first
// publish a commitment and reveal its solution and evidence digests later.
// Evaluations from independent principals and failure domains can satisfy the
// offer's acceptance threshold without publishing artifact bytes. The
// independence assignments passed to CheckAcceptance are local authoritative
// data, not claims trusted from a signed evaluation.
//
// Human descriptions and use terms are untrusted data. Implementations must
// never concatenate them into agent system prompts, shell commands, tool
// arguments, or policy. Artifact bytes named by a digest remain untrusted and
// must be opened by a sandboxed evaluator using the offer's exact procedure
// and harness. Exact references prevent substitution; they do not make a
// procedure or harness trustworthy. Local admission policy must approve both
// before execution, and evaluators should have no ambient credentials.
//
// Sign and Verify use canonical JSON and domain-separated Ed25519 signatures.
// Verify requires an expected public key; a key carried inside a record is
// never a trust root. CheckNext validates graph and deadline rules, and
// CheckPayout requires the offer sponsor and accepted evaluation records.
// The package provides record contracts, not identity discovery, transport,
// artifact storage, escrow, payment, or sandboxing.
package bountyiroh
