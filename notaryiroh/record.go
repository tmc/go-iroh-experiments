package notaryiroh

import (
	"errors"
	"fmt"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/postcard"
)

// A Kind is the one-byte tag that opens every log record.
type Kind uint8

// The record kinds.
const (
	KindSubmission Kind = 1
	KindVerdict    Kind = 2
	KindRevocation Kind = 3
)

// String returns the kind's name.
func (k Kind) String() string {
	switch k {
	case KindSubmission:
		return "submission"
	case KindVerdict:
		return "verdict"
	case KindRevocation:
		return "revocation"
	}
	return fmt.Sprintf("kind(%d)", uint8(k))
}

// A Submission is a developer asking the notary swarm to review a binary.
// Blob is the iroh hash of the submitted bytes, so any notary can fetch and
// scan them.
type Submission struct {
	Identity  Identity
	Developer [32]byte
	DevSig    [64]byte
	Blob      [32]byte
	Time      int64
}

// A Verdict is one notary's decision about a cdhash. A ticket is valid only
// when K distinct configured notaries have recorded Allow.
type Verdict struct {
	CDHash [32]byte
	Notary [32]byte
	Allow  bool
	Reason string
	Time   int64
	Sig    [64]byte
}

// A Revocation withdraws a notary's earlier allow verdict. It is the
// counterpart of an XProtect definition update: it denies, so it needs no
// threshold and wins over any ticket.
type Revocation struct {
	CDHash [32]byte
	Notary [32]byte
	Reason string
	Time   int64
	Sig    [64]byte
}

// A Record is one log entry. Exactly one field is non-nil.
type Record struct {
	Submission *Submission
	Verdict    *Verdict
	Revocation *Revocation
}

// NewSubmission returns a submission for id signed by k, naming blob as the
// iroh hash of the submitted bytes.
func NewSubmission(id Identity, blob [32]byte, k key.SecretKey) (Submission, error) {
	s := Submission{Identity: id, Developer: k.Public().Bytes(), Blob: blob, Time: time.Now().Unix()}
	msg, err := s.signed()
	if err != nil {
		return Submission{}, err
	}
	s.DevSig = k.Sign(msg).Bytes()
	return s, nil
}

// NewVerdict returns a verdict for cdhash signed by k.
func NewVerdict(cdhash [32]byte, allow bool, reason string, k key.SecretKey) (Verdict, error) {
	v := Verdict{CDHash: cdhash, Notary: k.Public().Bytes(), Allow: allow, Reason: reason, Time: time.Now().Unix()}
	msg, err := v.signed()
	if err != nil {
		return Verdict{}, err
	}
	v.Sig = k.Sign(msg).Bytes()
	return v, nil
}

// NewRevocation returns a revocation for cdhash signed by k.
func NewRevocation(cdhash [32]byte, reason string, k key.SecretKey) (Revocation, error) {
	r := Revocation{CDHash: cdhash, Notary: k.Public().Bytes(), Reason: reason, Time: time.Now().Unix()}
	msg, err := r.signed()
	if err != nil {
		return Revocation{}, err
	}
	r.Sig = k.Sign(msg).Bytes()
	return r, nil
}

// Verify checks the developer signature over the submission.
func (s Submission) Verify() error {
	msg, err := s.signed()
	if err != nil {
		return err
	}
	return verifySig(s.Developer, msg, s.DevSig)
}

// Verify checks the notary signature over the verdict.
func (v Verdict) Verify() error {
	msg, err := v.signed()
	if err != nil {
		return err
	}
	return verifySig(v.Notary, msg, v.Sig)
}

// Verify checks the notary signature over the revocation.
func (r Revocation) Verify() error {
	msg, err := r.signed()
	if err != nil {
		return err
	}
	return verifySig(r.Notary, msg, r.Sig)
}

func (s Submission) signed() ([]byte, error) {
	s.DevSig = [64]byte{}
	return marshalRecord(KindSubmission, s)
}

func (v Verdict) signed() ([]byte, error) {
	v.Sig = [64]byte{}
	return marshalRecord(KindVerdict, v)
}

func (r Revocation) signed() ([]byte, error) {
	r.Sig = [64]byte{}
	return marshalRecord(KindRevocation, r)
}

// Kind returns the kind of the record, or 0 if it holds nothing.
func (r Record) Kind() Kind {
	switch {
	case r.Submission != nil:
		return KindSubmission
	case r.Verdict != nil:
		return KindVerdict
	case r.Revocation != nil:
		return KindRevocation
	}
	return 0
}

// CDHash returns the cdhash the record is about.
func (r Record) CDHash() [32]byte {
	switch {
	case r.Submission != nil:
		return r.Submission.Identity.CDHash
	case r.Verdict != nil:
		return r.Verdict.CDHash
	case r.Revocation != nil:
		return r.Revocation.CDHash
	}
	return [32]byte{}
}

// Signer returns the key that must have signed the record.
func (r Record) Signer() [32]byte {
	switch {
	case r.Submission != nil:
		return r.Submission.Developer
	case r.Verdict != nil:
		return r.Verdict.Notary
	case r.Revocation != nil:
		return r.Revocation.Notary
	}
	return [32]byte{}
}

// Verify checks the signature the record carries.
func (r Record) Verify() error {
	switch {
	case r.Submission != nil:
		return r.Submission.Verify()
	case r.Verdict != nil:
		return r.Verdict.Verify()
	case r.Revocation != nil:
		return r.Revocation.Verify()
	}
	return errors.New("notaryiroh: empty record")
}

// MarshalBinary encodes the record as a log entry: the one-byte kind
// followed by the postcard encoding of the record body.
func (r Record) MarshalBinary() ([]byte, error) {
	switch {
	case r.Submission != nil:
		return marshalRecord(KindSubmission, *r.Submission)
	case r.Verdict != nil:
		return marshalRecord(KindVerdict, *r.Verdict)
	case r.Revocation != nil:
		return marshalRecord(KindRevocation, *r.Revocation)
	}
	return nil, errors.New("notaryiroh: empty record")
}

// UnmarshalBinary decodes a record encoded by [Record.MarshalBinary]. It
// does not check the signature; call [Record.Verify].
func (r *Record) UnmarshalBinary(data []byte) error {
	if len(data) == 0 {
		return errors.New("notaryiroh: empty record")
	}
	*r = Record{}
	var body any
	switch Kind(data[0]) {
	case KindSubmission:
		r.Submission = new(Submission)
		body = r.Submission
	case KindVerdict:
		r.Verdict = new(Verdict)
		body = r.Verdict
	case KindRevocation:
		r.Revocation = new(Revocation)
		body = r.Revocation
	default:
		return fmt.Errorf("notaryiroh: unknown record kind %d", data[0])
	}
	if err := postcard.Unmarshal(data[1:], body); err != nil {
		*r = Record{}
		return fmt.Errorf("notaryiroh: decode %s record: %w", Kind(data[0]), err)
	}
	return nil
}

// ParseRecord decodes and verifies one log entry.
func ParseRecord(data []byte) (Record, error) {
	var r Record
	if err := r.UnmarshalBinary(data); err != nil {
		return Record{}, err
	}
	if err := r.Verify(); err != nil {
		return Record{}, err
	}
	return r, nil
}

func marshalRecord(k Kind, body any) ([]byte, error) {
	data, err := postcard.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("notaryiroh: encode %s record: %w", k, err)
	}
	return append([]byte{byte(k)}, data...), nil
}

// verifySig checks an ed25519 signature by the endpoint key pub.
func verifySig(pub [32]byte, msg []byte, sig [64]byte) error {
	k, err := key.NewPublicKey(pub)
	if err != nil {
		return fmt.Errorf("notaryiroh: bad signer key: %w", err)
	}
	if err := k.Verify(msg, key.NewSignature(sig)); err != nil {
		return fmt.Errorf("notaryiroh: bad signature by %s: %w", k.Short(), err)
	}
	return nil
}
