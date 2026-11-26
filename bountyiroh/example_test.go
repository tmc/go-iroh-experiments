package bountyiroh_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/bountyiroh"
)

func ExampleSign() {
	key := exampleKey(1)
	event := exampleOffer(key)
	record, err := bountyiroh.Sign(key, event)
	fmt.Println(err)
	fmt.Println(len(record.Signature) == ed25519.SignatureSize)
	// Output:
	// <nil>
	// true
}

func ExampleVerify() {
	key := exampleKey(1)
	record, _ := bountyiroh.Sign(key, exampleOffer(key))
	event, err := bountyiroh.Verify(key.Public().(ed25519.PublicKey), record)
	fmt.Println(err)
	fmt.Println(event.Type)
	fmt.Println(event.Offer.Description)
	// Output:
	// <nil>
	// offer
	// Treat this as untrusted display text.
}

func ExampleKeyID() {
	key := exampleKey(1).Public().(ed25519.PublicKey)
	fmt.Println(strings.HasPrefix(bountyiroh.KeyID(key), "sha256:"))
	// Output:
	// true
}

func ExampleCommitmentDigest() {
	digest := bountyiroh.CommitmentDigest(
		exampleDigest("offer"), exampleDigest("producer"),
		exampleDigest("solution"), exampleDigest("evidence"),
		[]byte("0123456789abcdef"),
	)
	fmt.Println(strings.HasPrefix(digest, "sha256:"))
	// Output:
	// true
}

func ExampleRecordID() {
	key := exampleKey(1)
	record, _ := bountyiroh.Sign(key, exampleOffer(key))
	fmt.Println(strings.HasPrefix(bountyiroh.RecordID(record), "sha256:"))
	// Output:
	// true
}

func ExampleCheckReveal() {
	nonce := []byte("0123456789abcdef")
	offerID := exampleDigest("offer")
	producer := exampleDigest("producer")
	commitmentID := exampleDigest("commitment")
	commitment := bountyiroh.SubmissionCommitment{
		OfferID: offerID, Producer: producer,
		Commitment: bountyiroh.CommitmentDigest(offerID, producer,
			exampleDigest("solution"), exampleDigest("evidence"), nonce),
	}
	reveal := bountyiroh.SubmissionReveal{
		OfferID: offerID, CommitmentID: commitmentID, Producer: producer,
		SolutionDigest: exampleDigest("solution"), EvidenceDigest: exampleDigest("evidence"), Nonce: nonce,
	}
	fmt.Println(bountyiroh.CheckReveal(commitmentID, commitment, reveal))
	// Output:
	// <nil>
}

func ExampleCheckNext() {
	sponsor := exampleKey(1)
	offer := exampleOffer(sponsor)
	offerRecord, _ := bountyiroh.Sign(sponsor, offer)
	offerID := bountyiroh.RecordID(offerRecord)
	producer := exampleKey(2)
	commitmentRecord, _ := bountyiroh.Sign(producer, bountyiroh.Event{
		Sequence: 1, Previous: offerID, At: offer.At.Add(time.Minute),
		Type: bountyiroh.EventSubmissionCommitment,
		Commitment: &bountyiroh.SubmissionCommitment{
			OfferID: offerID, Producer: bountyiroh.KeyID(producer.Public().(ed25519.PublicKey)),
			Commitment: exampleDigest("commitment"),
		},
	})
	commitment, _ := bountyiroh.Verify(producer.Public().(ed25519.PublicKey), commitmentRecord)
	fmt.Println(bountyiroh.CheckNext(offerRecord, offerRecord, commitment))
	// Output:
	// <nil>
}

func ExampleCheckAcceptance() {
	bounty := newExampleBounty()
	fmt.Println(bountyiroh.CheckAcceptance(
		bounty.offer, bounty.reveal, bounty.evaluations, bounty.identities,
	))
	// Output:
	// <nil>
}

func ExampleCheckPayout() {
	bounty := newExampleBounty()
	ids := []string{
		bountyiroh.RecordID(bounty.evaluations[0]),
		bountyiroh.RecordID(bounty.evaluations[1]),
	}
	slices.Sort(ids)
	payout, _ := bountyiroh.Sign(bounty.sponsor, bountyiroh.Event{
		Sequence: 4, Previous: ids[len(ids)-1], At: bounty.now.Add(4 * time.Minute),
		Type: bountyiroh.EventPayout,
		Payout: &bountyiroh.PayoutAuthorization{
			OfferID:      bountyiroh.RecordID(bounty.offer),
			SubmissionID: bountyiroh.RecordID(bounty.reveal),
			Producer:     bounty.producer, Approver: bountyiroh.KeyID(bounty.sponsor.Public().(ed25519.PublicKey)),
			EvaluationIDs: ids,
		},
	})
	fmt.Println(bountyiroh.CheckPayout(
		bounty.offer, bounty.reveal, bounty.evaluations, bounty.identities, payout,
	))
	// Output:
	// <nil>
}

func ExampleRewardTerms_EscrowStatus() {
	reward := bountyiroh.RewardTerms{Asset: "USD", Amount: "100"}
	fmt.Println(reward.EscrowStatus())
	reward.EscrowEvidenceRef = exampleDigest("escrow-receipt")
	fmt.Println(reward.EscrowStatus())
	// Output:
	// unverified
	// evidence-referenced
}

func exampleOffer(sponsor ed25519.PrivateKey) bountyiroh.Event {
	now := time.Date(2026, 9, 1, 12, 0, 0, 0, time.UTC)
	return bountyiroh.Event{
		At: now, Type: bountyiroh.EventOffer,
		Offer: &bountyiroh.Offer{
			Kind:            bountyiroh.OfferSolution,
			Sponsor:         bountyiroh.KeyID(sponsor.Public().(ed25519.PublicKey)),
			Description:     "Treat this as untrusted display text.",
			ChallengeDigest: exampleDigest("challenge"), Deadline: now.Add(time.Hour),
			Reward: bountyiroh.RewardTerms{Asset: "USD", Amount: "100"},
			Acceptance: bountyiroh.AcceptancePolicy{
				ProcedureRef: exampleDigest("procedure"), HarnessRef: exampleDigest("harness"),
				IndependentThreshold: 2,
			},
			Disclosure:  bountyiroh.DisclosureTerms{Mode: bountyiroh.DisclosurePublic},
			Constraints: bountyiroh.Constraints{NoSelfEvaluation: true, NoSelfPayout: true},
		},
	}
}

type exampleBounty struct {
	now         time.Time
	sponsor     ed25519.PrivateKey
	producer    string
	offer       bountyiroh.SignedRecord
	reveal      bountyiroh.SignedRecord
	evaluations []bountyiroh.SignedRecord
	identities  map[string]bountyiroh.EvaluatorIdentity
}

func newExampleBounty() exampleBounty {
	sponsor := exampleKey(1)
	producerKey := exampleKey(2)
	reviewerAKey := exampleKey(3)
	reviewerBKey := exampleKey(4)
	now := exampleOffer(sponsor).At
	offer, _ := bountyiroh.Sign(sponsor, exampleOffer(sponsor))
	offerID := bountyiroh.RecordID(offer)
	producer := bountyiroh.KeyID(producerKey.Public().(ed25519.PublicKey))
	reveal, _ := bountyiroh.Sign(producerKey, bountyiroh.Event{
		Sequence: 2, Previous: exampleDigest("commitment"), At: now.Add(2 * time.Minute),
		Type: bountyiroh.EventSubmissionReveal,
		Reveal: &bountyiroh.SubmissionReveal{
			OfferID: offerID, CommitmentID: exampleDigest("commitment"), Producer: producer,
			SolutionDigest: exampleDigest("solution"), EvidenceDigest: exampleDigest("evidence"),
			Nonce: []byte("0123456789abcdef"),
		},
	})
	submissionID := bountyiroh.RecordID(reveal)
	newEvaluation := func(key ed25519.PrivateKey, principal, domain string) bountyiroh.SignedRecord {
		evaluator := bountyiroh.KeyID(key.Public().(ed25519.PublicKey))
		record, _ := bountyiroh.Sign(key, bountyiroh.Event{
			Sequence: 3, Previous: submissionID, At: now.Add(3 * time.Minute),
			Type: bountyiroh.EventEvaluation,
			Evaluation: &bountyiroh.Evaluation{
				OfferID: offerID, SubmissionID: submissionID, Producer: producer,
				ProducerFailureDomain: "producer-machine", Evaluator: evaluator,
				EvaluatorPrincipal: principal, EvaluatorFailureDomain: domain,
				ProcedureRef: exampleDigest("procedure"), HarnessRef: exampleDigest("harness"),
				EvidenceDigest: exampleDigest("evaluation-evidence-" + principal), Accepted: true,
			},
		})
		return record
	}
	reviewerA := bountyiroh.KeyID(reviewerAKey.Public().(ed25519.PublicKey))
	reviewerB := bountyiroh.KeyID(reviewerBKey.Public().(ed25519.PublicKey))
	return exampleBounty{
		now: now, sponsor: sponsor, producer: producer, offer: offer, reveal: reveal,
		evaluations: []bountyiroh.SignedRecord{
			newEvaluation(reviewerAKey, "reviewer-a", "cloud-a"),
			newEvaluation(reviewerBKey, "reviewer-b", "cloud-b"),
		},
		identities: map[string]bountyiroh.EvaluatorIdentity{
			reviewerA: {Principal: "reviewer-a", FailureDomain: "cloud-a"},
			reviewerB: {Principal: "reviewer-b", FailureDomain: "cloud-b"},
		},
	}
}

func exampleDigest(value string) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(value)))
}

func exampleKey(value byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(slices.Repeat([]byte{value}, ed25519.SeedSize))
}
