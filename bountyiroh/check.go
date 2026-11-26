package bountyiroh

import (
	"errors"
	"fmt"
)

// CheckReveal verifies that reveal opens commitmentID and commitment.
func CheckReveal(commitmentID string, commitment SubmissionCommitment, reveal SubmissionReveal) error {
	if err := validateCommitment(&commitment, commitment.Producer); err != nil {
		return err
	}
	if err := validateReveal(&reveal, reveal.Producer); err != nil {
		return err
	}
	if err := validateDigest("commitment record", commitmentID); err != nil {
		return err
	}
	if reveal.CommitmentID != commitmentID {
		return errors.New("reveal does not name the expected commitment")
	}
	if reveal.OfferID != commitment.OfferID || reveal.Producer != commitment.Producer {
		return errors.New("reveal scope does not match commitment")
	}
	want := CommitmentDigest(reveal.OfferID, reveal.Producer, reveal.SolutionDigest,
		reveal.EvidenceDigest, reveal.Nonce)
	if commitment.Commitment != want {
		return errors.New("reveal does not open commitment")
	}
	return nil
}

// CheckNext verifies the graph link, sequence, time, and offer scope of next.
// The caller must Verify offerRecord and previous before passing them to
// CheckNext.
func CheckNext(offerRecord, previous SignedRecord, next Event) error {
	offerID, offer, err := offerFromRecord(offerRecord)
	if err != nil {
		return err
	}
	previousEvent, err := decodeEvent(previous.Payload)
	if err != nil {
		return fmt.Errorf("decode previous record: %w", err)
	}
	if previousEvent.Type == EventOffer {
		if RecordID(previous) != offerID {
			return errors.New("previous offer has the wrong record ID")
		}
	} else if scopedOfferID(&previousEvent) != offerID {
		return errors.New("previous record has the wrong offer scope")
	}
	if next.Type == EventOffer {
		return errors.New("an offer cannot follow another record")
	}
	if err := validateEvent(&next); err != nil {
		return err
	}
	if next.Previous != RecordID(previous) {
		return errors.New("next record does not name its predecessor")
	}
	if next.Sequence != previousEvent.Sequence+1 {
		return errors.New("next record has the wrong sequence")
	}
	if next.At.Before(previousEvent.At) {
		return errors.New("next record predates its predecessor")
	}
	if hasOfferDeadline(next.Type) && next.At.After(offer.Deadline) {
		return errors.New("next record follows the offer deadline")
	}
	if scopedOfferID(&next) != offerID {
		return errors.New("next record has the wrong offer scope")
	}
	return checkTransition(previous, previousEvent, next)
}

// CheckAcceptance verifies that signed evaluation records meet an offer's
// exact procedure, harness, and independent-principal/failure-domain
// threshold. identities is local authoritative data; signed identity claims
// alone never satisfy the threshold. The caller must Verify every record
// before passing it to CheckAcceptance.
func CheckAcceptance(offerRecord, revealRecord SignedRecord, evaluationRecords []SignedRecord,
	identities map[string]EvaluatorIdentity) error {
	offerID, offer, err := offerFromRecord(offerRecord)
	if err != nil {
		return err
	}
	revealEvent, err := eventOfType(revealRecord, EventSubmissionReveal)
	if err != nil {
		return fmt.Errorf("reveal record: %w", err)
	}
	reveal := revealEvent.Reveal
	if reveal.OfferID != offerID {
		return errors.New("reveal has the wrong offer scope")
	}
	submissionID := RecordID(revealRecord)
	principals := make(map[string]bool)
	domains := make(map[string]bool)
	for i, record := range evaluationRecords {
		event, err := eventOfType(record, EventEvaluation)
		if err != nil {
			return fmt.Errorf("evaluation %d: %w", i, err)
		}
		if event.Previous != submissionID || event.Sequence != revealEvent.Sequence+1 {
			return fmt.Errorf("evaluation %d has the wrong graph link", i)
		}
		if event.At.Before(revealEvent.At) || event.At.After(offer.Deadline) {
			return fmt.Errorf("evaluation %d is outside the allowed time range", i)
		}
		evaluation := event.Evaluation
		if evaluation.OfferID != offerID || evaluation.SubmissionID != submissionID ||
			evaluation.Producer != reveal.Producer {
			return fmt.Errorf("evaluation %d has the wrong submission scope", i)
		}
		if evaluation.ProcedureRef != offer.Acceptance.ProcedureRef ||
			evaluation.HarnessRef != offer.Acceptance.HarnessRef {
			return fmt.Errorf("evaluation %d used a different procedure or harness", i)
		}
		identity, ok := identities[evaluation.Evaluator]
		if !ok || identity.Principal == "" || identity.FailureDomain == "" {
			return fmt.Errorf("evaluation %d has no authoritative evaluator identity", i)
		}
		if evaluation.EvaluatorPrincipal != identity.Principal ||
			evaluation.EvaluatorFailureDomain != identity.FailureDomain {
			return fmt.Errorf("evaluation %d has false independence claims", i)
		}
		if !evaluation.Accepted {
			continue
		}
		if principals[identity.Principal] || domains[identity.FailureDomain] {
			continue
		}
		principals[identity.Principal] = true
		domains[identity.FailureDomain] = true
	}
	if len(principals) < offer.Acceptance.IndependentThreshold {
		return fmt.Errorf("acceptance requires %d independent evaluations; got %d",
			offer.Acceptance.IndependentThreshold, len(principals))
	}
	return nil
}

// CheckPayout verifies sponsor authorization and the evaluations named by a
// signed payout record. The caller must Verify every record before passing it
// to CheckPayout.
func CheckPayout(offerRecord, revealRecord SignedRecord, evaluationRecords []SignedRecord,
	identities map[string]EvaluatorIdentity, payoutRecord SignedRecord) error {
	offerID, offer, err := offerFromRecord(offerRecord)
	if err != nil {
		return err
	}
	revealEvent, err := eventOfType(revealRecord, EventSubmissionReveal)
	if err != nil {
		return fmt.Errorf("reveal record: %w", err)
	}
	payoutEvent, err := eventOfType(payoutRecord, EventPayout)
	if err != nil {
		return fmt.Errorf("payout record: %w", err)
	}
	payout := payoutEvent.Payout
	submissionID := RecordID(revealRecord)
	if payout.OfferID != offerID || payout.SubmissionID != submissionID ||
		payout.Producer != revealEvent.Reveal.Producer {
		return errors.New("payout has the wrong submission scope")
	}
	if payout.Approver != offer.Sponsor {
		return errors.New("payout is not authorized by the offer sponsor")
	}
	byID := make(map[string]SignedRecord, len(evaluationRecords))
	for _, record := range evaluationRecords {
		byID[RecordID(record)] = record
	}
	selected := make([]SignedRecord, 0, len(payout.EvaluationIDs))
	for _, id := range payout.EvaluationIDs {
		record, ok := byID[id]
		if !ok {
			return fmt.Errorf("payout names unknown evaluation %s", id)
		}
		selected = append(selected, record)
	}
	return CheckAcceptance(offerRecord, revealRecord, selected, identities)
}

func offerFromRecord(record SignedRecord) (string, *Offer, error) {
	event, err := eventOfType(record, EventOffer)
	if err != nil {
		return "", nil, fmt.Errorf("offer record: %w", err)
	}
	return RecordID(record), event.Offer, nil
}

func eventOfType(record SignedRecord, eventType EventType) (Event, error) {
	event, err := decodeEvent(record.Payload)
	if err != nil {
		return Event{}, err
	}
	if event.Type != eventType {
		return Event{}, fmt.Errorf("record type is %q, want %q", event.Type, eventType)
	}
	return event, nil
}

func hasOfferDeadline(eventType EventType) bool {
	switch eventType {
	case EventSubmissionCommitment, EventSubmissionReveal, EventEvaluation:
		return true
	default:
		return false
	}
}

func checkTransition(previous SignedRecord, previousEvent, next Event) error {
	switch next.Type {
	case EventSubmissionCommitment:
		if previousEvent.Type != EventOffer {
			return errors.New("commitment must follow an offer")
		}
	case EventSubmissionReveal:
		if previousEvent.Type != EventSubmissionCommitment {
			return errors.New("reveal must follow a commitment")
		}
		return CheckReveal(RecordID(previous), *previousEvent.Commitment, *next.Reveal)
	case EventEvaluation:
		if previousEvent.Type != EventSubmissionReveal {
			return errors.New("evaluation must follow a reveal")
		}
		if next.Evaluation.SubmissionID != RecordID(previous) ||
			next.Evaluation.Producer != previousEvent.Reveal.Producer {
			return errors.New("evaluation has the wrong revealed submission")
		}
	case EventPayout:
		if previousEvent.Type != EventEvaluation {
			return errors.New("payout must follow an evaluation")
		}
		if next.Payout.SubmissionID != previousEvent.Evaluation.SubmissionID ||
			next.Payout.Producer != previousEvent.Evaluation.Producer {
			return errors.New("payout has the wrong evaluated submission")
		}
	case EventTraceDisclosure:
		if previousEvent.Type != EventOffer && previousEvent.Type != EventPayout {
			return errors.New("trace disclosure must follow an offer or payout")
		}
	}
	return nil
}

func scopedOfferID(event *Event) string {
	switch event.Type {
	case EventSubmissionCommitment:
		return event.Commitment.OfferID
	case EventSubmissionReveal:
		return event.Reveal.OfferID
	case EventEvaluation:
		return event.Evaluation.OfferID
	case EventPayout:
		return event.Payout.OfferID
	case EventTraceDisclosure:
		return event.TraceDisclosure.OfferID
	default:
		return ""
	}
}
