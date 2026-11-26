package bountyiroh

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"
)

const (
	maxPayloadSize = 1 << 20
	maxTextSize    = 16 << 10
)

var (
	amountRE = regexp.MustCompile(`^[1-9][0-9]*(\.[0-9]*[1-9])?$`)
	nameRE   = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9._/-]{0,127}$`)
)

// OfferKind identifies the result requested by an offer.
type OfferKind string

const (
	OfferSolution     OfferKind = "solution"
	OfferVerification OfferKind = "verification"
	OfferTrace        OfferKind = "trace"
)

// DisclosureMode identifies how a result may be disclosed.
type DisclosureMode string

const (
	DisclosurePublic     DisclosureMode = "public"
	DisclosureEncrypted  DisclosureMode = "encrypted"
	DisclosureOnPurchase DisclosureMode = "on-purchase"
)

// EventType identifies a bounty record payload.
type EventType string

const (
	EventOffer                EventType = "offer"
	EventSubmissionCommitment EventType = "submission-commitment"
	EventSubmissionReveal     EventType = "submission-reveal"
	EventEvaluation           EventType = "evaluation"
	EventPayout               EventType = "payout"
	EventTraceDisclosure      EventType = "trace-disclosure"
)

// EscrowStatus describes what an offer proves about escrow.
type EscrowStatus string

const (
	EscrowUnverified         EscrowStatus = "unverified"
	EscrowEvidenceReferenced EscrowStatus = "evidence-referenced"
)

// RewardTerms describes a promised reward. EscrowEvidenceRef is evidence to
// verify with the named payment system, not proof that funds are available.
type RewardTerms struct {
	Asset             string `json:"asset"`
	Amount            string `json:"amount"`
	EscrowEvidenceRef string `json:"escrow_evidence_ref,omitempty"`
}

// EscrowStatus reports whether the reward names escrow evidence.
func (r RewardTerms) EscrowStatus() EscrowStatus {
	if r.EscrowEvidenceRef == "" {
		return EscrowUnverified
	}
	return EscrowEvidenceReferenced
}

// AcceptancePolicy fixes the procedure, harness, and independent evaluator
// threshold used to decide whether a submission is accepted.
type AcceptancePolicy struct {
	ProcedureRef         string `json:"procedure_ref"`
	HarnessRef           string `json:"harness_ref"`
	IndependentThreshold int    `json:"independent_threshold"`
}

// DisclosureTerms describes how a result may be disclosed.
type DisclosureTerms struct {
	Mode        DisclosureMode `json:"mode"`
	UseTermsRef string         `json:"use_terms_ref,omitempty"`
}

// Constraints records separation-of-duty requirements.
type Constraints struct {
	NoSelfEvaluation bool `json:"no_self_evaluation"`
	NoSelfPayout     bool `json:"no_self_payout"`
}

// Offer fixes the terms of a bounty. Description is untrusted display text.
type Offer struct {
	Kind            OfferKind        `json:"kind"`
	ParentOfferID   string           `json:"parent_offer_id,omitempty"`
	Sponsor         string           `json:"sponsor"`
	Description     string           `json:"description"`
	ChallengeDigest string           `json:"challenge_digest"`
	Deadline        time.Time        `json:"deadline"`
	Reward          RewardTerms      `json:"reward"`
	Acceptance      AcceptancePolicy `json:"acceptance"`
	Disclosure      DisclosureTerms  `json:"disclosure"`
	Constraints     Constraints      `json:"constraints"`
}

// SubmissionCommitment commits a producer to a submission without revealing
// its artifact digests.
type SubmissionCommitment struct {
	OfferID    string `json:"offer_id"`
	Producer   string `json:"producer"`
	Commitment string `json:"commitment"`
}

// SubmissionReveal opens a SubmissionCommitment.
type SubmissionReveal struct {
	OfferID        string `json:"offer_id"`
	CommitmentID   string `json:"commitment_id"`
	Producer       string `json:"producer"`
	SolutionDigest string `json:"solution_digest"`
	EvidenceDigest string `json:"evidence_digest"`
	Nonce          []byte `json:"nonce"`
}

// Evaluation records one evaluator's result. Principal and failure-domain
// claims are informational until matched against local authoritative data by
// CheckAcceptance.
type Evaluation struct {
	OfferID                string `json:"offer_id"`
	SubmissionID           string `json:"submission_id"`
	Producer               string `json:"producer"`
	ProducerFailureDomain  string `json:"producer_failure_domain"`
	Evaluator              string `json:"evaluator"`
	EvaluatorPrincipal     string `json:"evaluator_principal"`
	EvaluatorFailureDomain string `json:"evaluator_failure_domain"`
	ProcedureRef           string `json:"procedure_ref"`
	HarnessRef             string `json:"harness_ref"`
	EvidenceDigest         string `json:"evidence_digest"`
	Accepted               bool   `json:"accepted"`
}

// EvaluatorIdentity is locally authoritative independence data for an
// evaluator key.
type EvaluatorIdentity struct {
	Principal     string
	FailureDomain string
}

// PayoutAuthorization authorizes settlement after named evaluations satisfy
// an offer. CheckPayout requires Approver to be the offer sponsor.
type PayoutAuthorization struct {
	OfferID       string   `json:"offer_id"`
	SubmissionID  string   `json:"submission_id"`
	Producer      string   `json:"producer"`
	Approver      string   `json:"approver"`
	EvaluationIDs []string `json:"evaluation_ids"`
}

// TraceDisclosure binds a delivered trace view to its source, buyer, terms,
// watermark, and payment reference. Purpose is untrusted display text.
type TraceDisclosure struct {
	OfferID           string            `json:"offer_id"`
	Provider          string            `json:"provider"`
	PreviewDigest     string            `json:"preview_digest"`
	OriginalDigest    string            `json:"original_digest"`
	ViewDigest        string            `json:"view_digest"`
	Purpose           string            `json:"purpose"`
	UseTermsRef       string            `json:"use_terms_ref"`
	BuyerKey          ed25519.PublicKey `json:"buyer_key"`
	WatermarkScheme   string            `json:"watermark_scheme"`
	PaymentReceiptRef string            `json:"payment_receipt_ref"`
}

// Event is the canonical payload of a SignedRecord. Exactly one typed payload
// must match Type.
type Event struct {
	Sequence        uint64                `json:"sequence"`
	Previous        string                `json:"previous,omitempty"`
	At              time.Time             `json:"at"`
	Type            EventType             `json:"type"`
	ActorKey        string                `json:"actor_key"`
	Offer           *Offer                `json:"offer,omitempty"`
	Commitment      *SubmissionCommitment `json:"commitment,omitempty"`
	Reveal          *SubmissionReveal     `json:"reveal,omitempty"`
	Evaluation      *Evaluation           `json:"evaluation,omitempty"`
	Payout          *PayoutAuthorization  `json:"payout,omitempty"`
	TraceDisclosure *TraceDisclosure      `json:"trace_disclosure,omitempty"`
}

// SignedRecord contains canonical JSON and its domain-separated signature.
type SignedRecord struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

// KeyID returns the content identifier of an Ed25519 public key.
func KeyID(key ed25519.PublicKey) string {
	return digest("bountyiroh key v1", key)
}

// CommitmentDigest commits to an offer, producer, solution, evidence, and
// nonce. The nonce must be kept secret until reveal.
func CommitmentDigest(offerID, producer, solutionDigest, evidenceDigest string, nonce []byte) string {
	return framedDigest("bountyiroh commitment v1", []byte(offerID), []byte(producer),
		[]byte(solutionDigest), []byte(evidenceDigest), nonce)
}

// RecordID returns the content identifier of record, including its signature.
func RecordID(record SignedRecord) string {
	return framedDigest("bountyiroh record v1", record.Payload, record.Signature)
}

// Sign validates event, encodes it as canonical JSON, and signs it with key.
func Sign(key ed25519.PrivateKey, event Event) (SignedRecord, error) {
	if len(key) != ed25519.PrivateKeySize {
		return SignedRecord{}, errors.New("invalid private key")
	}
	event.ActorKey = KeyID(key.Public().(ed25519.PublicKey))
	event.At = event.At.UTC()
	if err := validateEvent(&event); err != nil {
		return SignedRecord{}, err
	}
	payload, err := json.Marshal(event)
	if err != nil {
		return SignedRecord{}, fmt.Errorf("encode event: %w", err)
	}
	if len(payload) > maxPayloadSize {
		return SignedRecord{}, errors.New("event payload is too large")
	}
	signature := ed25519.Sign(key, signedMessage(payload))
	return SignedRecord{Payload: payload, Signature: signature}, nil
}

// Verify verifies record with expectedKey and returns its canonical event.
// The key named by the payload is not used as a trust root.
func Verify(expectedKey ed25519.PublicKey, record SignedRecord) (Event, error) {
	if len(expectedKey) != ed25519.PublicKeySize {
		return Event{}, errors.New("invalid expected public key")
	}
	if len(record.Payload) == 0 || len(record.Payload) > maxPayloadSize {
		return Event{}, errors.New("invalid event payload size")
	}
	if len(record.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(expectedKey, signedMessage(record.Payload), record.Signature) {
		return Event{}, errors.New("invalid record signature")
	}
	event, err := decodeEvent(record.Payload)
	if err != nil {
		return Event{}, err
	}
	if event.ActorKey != KeyID(expectedKey) {
		return Event{}, errors.New("record actor does not match expected key")
	}
	return event, nil
}

func signedMessage(payload []byte) []byte {
	message := make([]byte, 0, len(payload)+32)
	message = append(message, "bountyiroh signature v1\x00"...)
	message = append(message, payload...)
	return message
}

func decodeEvent(payload []byte) (Event, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var event Event
	if err := decoder.Decode(&event); err != nil {
		return Event{}, fmt.Errorf("decode event: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return Event{}, err
	}
	if err := validateEvent(&event); err != nil {
		return Event{}, err
	}
	canonical, err := json.Marshal(event)
	if err != nil {
		return Event{}, fmt.Errorf("encode event: %w", err)
	}
	if !bytes.Equal(canonical, payload) {
		return Event{}, errors.New("event payload is not canonical JSON")
	}
	return event, nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("event payload has trailing JSON")
		}
		return fmt.Errorf("decode event trailer: %w", err)
	}
	return nil
}

func validateEvent(event *Event) error {
	if event.At.IsZero() {
		return errors.New("event time is required")
	}
	_, offset := event.At.Zone()
	if offset != 0 {
		return errors.New("event time must use UTC")
	}
	if err := validateDigest("actor key", event.ActorKey); err != nil {
		return err
	}
	payloads := 0
	for _, present := range []bool{event.Offer != nil, event.Commitment != nil, event.Reveal != nil,
		event.Evaluation != nil, event.Payout != nil, event.TraceDisclosure != nil} {
		if present {
			payloads++
		}
	}
	if payloads != 1 {
		return errors.New("event must contain exactly one payload")
	}
	if event.Type == EventOffer {
		if event.Sequence != 0 || event.Previous != "" {
			return errors.New("offer must be the first record")
		}
	} else {
		if event.Sequence == 0 {
			return errors.New("non-offer sequence must be positive")
		}
		if err := validateDigest("previous record", event.Previous); err != nil {
			return err
		}
	}
	switch event.Type {
	case EventOffer:
		if event.Offer == nil {
			return errors.New("offer event has the wrong payload")
		}
		return validateOffer(event.Offer, event.ActorKey, event.At)
	case EventSubmissionCommitment:
		if event.Commitment == nil {
			return errors.New("commitment event has the wrong payload")
		}
		return validateCommitment(event.Commitment, event.ActorKey)
	case EventSubmissionReveal:
		if event.Reveal == nil {
			return errors.New("reveal event has the wrong payload")
		}
		return validateReveal(event.Reveal, event.ActorKey)
	case EventEvaluation:
		if event.Evaluation == nil {
			return errors.New("evaluation event has the wrong payload")
		}
		return validateEvaluation(event.Evaluation, event.ActorKey)
	case EventPayout:
		if event.Payout == nil {
			return errors.New("payout event has the wrong payload")
		}
		return validatePayout(event.Payout, event.ActorKey)
	case EventTraceDisclosure:
		if event.TraceDisclosure == nil {
			return errors.New("trace-disclosure event has the wrong payload")
		}
		return validateTraceDisclosure(event.TraceDisclosure, event.ActorKey)
	default:
		return errors.New("unknown event type")
	}
}

func validateOffer(offer *Offer, actor string, at time.Time) error {
	switch offer.Kind {
	case OfferSolution, OfferVerification, OfferTrace:
	default:
		return errors.New("unknown offer kind")
	}
	if offer.Sponsor != actor {
		return errors.New("offer sponsor does not match actor")
	}
	if offer.ParentOfferID != "" {
		if err := validateDigest("parent offer", offer.ParentOfferID); err != nil {
			return err
		}
	}
	if strings.TrimSpace(offer.Description) == "" || len(offer.Description) > maxTextSize {
		return errors.New("offer description is empty or too large")
	}
	if err := validateDigest("challenge", offer.ChallengeDigest); err != nil {
		return err
	}
	if !offer.Deadline.After(at) {
		return errors.New("offer deadline must follow its event time")
	}
	if !nameRE.MatchString(offer.Reward.Asset) {
		return errors.New("invalid reward asset")
	}
	if !amountRE.MatchString(offer.Reward.Amount) {
		return errors.New("invalid reward amount")
	}
	if offer.Reward.EscrowEvidenceRef != "" {
		if err := validateDigest("escrow evidence", offer.Reward.EscrowEvidenceRef); err != nil {
			return err
		}
	}
	if err := validateDigest("acceptance procedure", offer.Acceptance.ProcedureRef); err != nil {
		return err
	}
	if err := validateDigest("acceptance harness", offer.Acceptance.HarnessRef); err != nil {
		return err
	}
	if offer.Acceptance.IndependentThreshold < 1 || offer.Acceptance.IndependentThreshold > 64 {
		return errors.New("independent threshold must be between 1 and 64")
	}
	switch offer.Disclosure.Mode {
	case DisclosurePublic, DisclosureEncrypted, DisclosureOnPurchase:
	default:
		return errors.New("unknown disclosure mode")
	}
	if offer.Disclosure.UseTermsRef != "" {
		if err := validateDigest("use terms", offer.Disclosure.UseTermsRef); err != nil {
			return err
		}
	}
	if !offer.Constraints.NoSelfEvaluation || !offer.Constraints.NoSelfPayout {
		return errors.New("no-self-evaluation and no-self-payout constraints are required")
	}
	return nil
}

func validateCommitment(commitment *SubmissionCommitment, actor string) error {
	if err := validateDigest("offer", commitment.OfferID); err != nil {
		return err
	}
	if commitment.Producer != actor {
		return errors.New("commitment producer does not match actor")
	}
	return validateDigest("commitment", commitment.Commitment)
}

func validateReveal(reveal *SubmissionReveal, actor string) error {
	if err := validateDigests(
		digestField{"offer", reveal.OfferID},
		digestField{"commitment record", reveal.CommitmentID},
		digestField{"solution", reveal.SolutionDigest},
		digestField{"evidence", reveal.EvidenceDigest},
	); err != nil {
		return err
	}
	if reveal.Producer != actor {
		return errors.New("reveal producer does not match actor")
	}
	if len(reveal.Nonce) < 16 || len(reveal.Nonce) > 1024 {
		return errors.New("reveal nonce must contain 16 to 1024 bytes")
	}
	return nil
}

func validateEvaluation(evaluation *Evaluation, actor string) error {
	if err := validateDigests(
		digestField{"offer", evaluation.OfferID},
		digestField{"submission", evaluation.SubmissionID},
		digestField{"producer", evaluation.Producer},
		digestField{"evaluator", evaluation.Evaluator},
		digestField{"procedure", evaluation.ProcedureRef},
		digestField{"harness", evaluation.HarnessRef},
		digestField{"evidence", evaluation.EvidenceDigest},
	); err != nil {
		return err
	}
	if evaluation.Evaluator != actor {
		return errors.New("evaluation evaluator does not match actor")
	}
	if evaluation.Producer == evaluation.Evaluator {
		return errors.New("a producer cannot evaluate its own submission")
	}
	if !nameRE.MatchString(evaluation.EvaluatorPrincipal) {
		return errors.New("invalid evaluator principal")
	}
	if !nameRE.MatchString(evaluation.ProducerFailureDomain) ||
		!nameRE.MatchString(evaluation.EvaluatorFailureDomain) {
		return errors.New("invalid failure domain")
	}
	return nil
}

func validatePayout(payout *PayoutAuthorization, actor string) error {
	if err := validateDigests(
		digestField{"offer", payout.OfferID},
		digestField{"submission", payout.SubmissionID},
		digestField{"producer", payout.Producer},
		digestField{"approver", payout.Approver},
	); err != nil {
		return err
	}
	if payout.Approver != actor {
		return errors.New("payout approver does not match actor")
	}
	if payout.Producer == payout.Approver {
		return errors.New("a producer cannot approve its own payout")
	}
	if len(payout.EvaluationIDs) == 0 || len(payout.EvaluationIDs) > 64 {
		return errors.New("payout requires 1 to 64 evaluations")
	}
	if !slices.IsSorted(payout.EvaluationIDs) {
		return errors.New("payout evaluation IDs must be sorted")
	}
	for i, id := range payout.EvaluationIDs {
		if err := validateDigest("payout evaluation", id); err != nil {
			return err
		}
		if i > 0 && id == payout.EvaluationIDs[i-1] {
			return errors.New("payout evaluation IDs must be unique")
		}
	}
	return nil
}

func validateTraceDisclosure(disclosure *TraceDisclosure, actor string) error {
	if err := validateDigests(
		digestField{"offer", disclosure.OfferID},
		digestField{"provider", disclosure.Provider},
		digestField{"preview", disclosure.PreviewDigest},
		digestField{"original", disclosure.OriginalDigest},
		digestField{"view", disclosure.ViewDigest},
		digestField{"use terms", disclosure.UseTermsRef},
		digestField{"payment receipt", disclosure.PaymentReceiptRef},
	); err != nil {
		return err
	}
	if disclosure.Provider != actor {
		return errors.New("trace provider does not match actor")
	}
	if len(disclosure.BuyerKey) != ed25519.PublicKeySize {
		return errors.New("invalid trace buyer key")
	}
	if strings.TrimSpace(disclosure.Purpose) == "" || len(disclosure.Purpose) > maxTextSize {
		return errors.New("trace purpose is empty or too large")
	}
	if !nameRE.MatchString(disclosure.WatermarkScheme) {
		return errors.New("invalid watermark scheme")
	}
	return nil
}

func validateDigest(name, value string) error {
	if !strings.HasPrefix(value, "sha256:") || len(value) != len("sha256:")+sha256.Size*2 {
		return fmt.Errorf("invalid %s digest", name)
	}
	encoded := value[len("sha256:"):]
	if encoded != strings.ToLower(encoded) {
		return fmt.Errorf("invalid %s digest", name)
	}
	if _, err := hex.DecodeString(encoded); err != nil {
		return fmt.Errorf("invalid %s digest", name)
	}
	return nil
}

type digestField struct {
	name  string
	value string
}

func validateDigests(fields ...digestField) error {
	for _, field := range fields {
		if err := validateDigest(field.name, field.value); err != nil {
			return err
		}
	}
	return nil
}

func digest(domain string, data []byte) string {
	return framedDigest(domain, data)
}

func framedDigest(domain string, values ...[]byte) string {
	hash := sha256.New()
	writeFrame(hash, []byte(domain))
	for _, value := range values {
		writeFrame(hash, value)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func writeFrame(writer io.Writer, value []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(value)))
	_, _ = writer.Write(size[:])
	_, _ = writer.Write(value)
}
