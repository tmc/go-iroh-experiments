package agreementiroh

import (
	"errors"
	"fmt"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
	"lukechampine.com/blake3"
)

// TopicID returns the gossip topic of a log. Every kind of message travels
// on it behind a one-byte kind prefix.
func TopicID(g Genesis) gossip.TopicID {
	h := g.Hash()
	return gossip.TopicID(blake3.Sum256(append([]byte("agreementiroh/v1\n"), h[:]...)))
}

// Topic message kinds.
const (
	kindEntry    byte = 1 // a candidate log entry, as raw bytes
	kindBlock    byte = 2 // a proposed block
	kindProposal byte = 3 // a proposer's sortition claim for a block
	kindVote     byte = 4 // a committee vote
	kindFinal    byte = 5 // a committed block with its entries and certificate
	kindWant     byte = 6 // a request for a block a node agreed on but lacks
)

func envelope(kind byte, payload []byte) []byte {
	return append([]byte{kind}, payload...)
}

func openEnvelope(msg []byte) (kind byte, payload []byte, ok bool) {
	if len(msg) < 2 || msg[0] < kindEntry || msg[0] > kindWant {
		return 0, nil, false
	}
	return msg[0], msg[1:], true
}

// A Proposal claims the right to propose a block: the proposer's sortition
// proof for the round, and the hash of the block it proposes. The priority
// that orders proposals is computed from the proof, not carried, so it
// cannot be inflated.
type Proposal struct {
	Round    uint64
	Block    [32]byte
	Proposer key.EndpointID
	VRFHash  [vrf.OutputSize]byte
	Proof    vrf.Proof
	J        uint64
	Sig      key.Signature
}

// A Vote is one account's committee vote for a value at a step of a round,
// with the sortition proof that put it on the committee. It counts J
// times.
type Vote struct {
	Round   uint64
	Step    uint64
	Value   [32]byte
	Voter   key.EndpointID
	VRFHash [vrf.OutputSize]byte
	Proof   vrf.Proof
	J       uint64
	Sig     key.Signature
}

// tau returns the expected committee size of a step.
func (p Params) tau(step uint64) uint64 {
	if step == StepFinal {
		return p.TauFinal
	}
	return p.TauStep
}

// body is the vote without its signature; signed prefixes the domain
// separator the signature covers.
func (v Vote) body() []byte {
	var buf []byte
	buf = appendU64(buf, v.Round)
	buf = appendU64(buf, v.Step)
	buf = append(buf, v.Value[:]...)
	id := v.Voter.Bytes()
	buf = append(buf, id[:]...)
	buf = append(buf, v.VRFHash[:]...)
	buf = append(buf, v.Proof[:]...)
	return appendU64(buf, v.J)
}

func (v Vote) signed() []byte {
	return append([]byte("agreementiroh/v1/vote\n"), v.body()...)
}

// Sign fills in the vote's signature.
func (v *Vote) Sign(sk key.SecretKey) { v.Sig = sk.Sign(v.signed()) }

// Verify checks the vote's signature and sortition proof against the stake
// table and the round seed, and returns the weight it carries.
func (v Vote) Verify(stake Stake, p Params, seed [32]byte) (uint64, error) {
	if err := v.Voter.PublicKey().Verify(v.signed(), v.Sig); err != nil {
		return 0, fmt.Errorf("agreementiroh: vote signature: %w", err)
	}
	w := stake[v.Voter]
	if w == 0 {
		return 0, fmt.Errorf("agreementiroh: vote from unstaked account %v", v.Voter.Short())
	}
	tau := p.tau(v.Step)
	j, err := VerifySort(v.Voter, v.VRFHash, v.Proof, seed, RoleCommittee, v.Round, v.Step, tau, w, stake.Total())
	if err != nil {
		return 0, err
	}
	if j != v.J || j == 0 {
		return 0, fmt.Errorf("agreementiroh: vote claims %d sub-users, sortition gives %d", v.J, j)
	}
	return j, nil
}

// MarshalBinary encodes the vote.
func (v Vote) MarshalBinary() ([]byte, error) {
	sig := v.Sig.Bytes()
	return append(v.body(), sig[:]...), nil
}

// UnmarshalBinary decodes a vote encoded by MarshalBinary.
func (v *Vote) UnmarshalBinary(data []byte) error {
	var (
		f   []byte
		err error
	)
	if v.Round, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: vote round: %w", err)
	}
	if v.Step, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: vote step: %w", err)
	}
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: vote value: %w", err)
	}
	v.Value = [32]byte(f)
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: vote voter: %w", err)
	}
	v.Voter = key.UncheckedEndpointID([32]byte(f))
	if f, data, err = readFixed(data, vrf.OutputSize); err != nil {
		return fmt.Errorf("agreementiroh: vote vrf hash: %w", err)
	}
	v.VRFHash = [vrf.OutputSize]byte(f)
	if f, data, err = readFixed(data, vrf.ProofSize); err != nil {
		return fmt.Errorf("agreementiroh: vote proof: %w", err)
	}
	v.Proof = vrf.Proof(f)
	if v.J, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: vote sub-users: %w", err)
	}
	if f, data, err = readFixed(data, key.SignatureSize); err != nil {
		return fmt.Errorf("agreementiroh: vote signature: %w", err)
	}
	v.Sig = key.NewSignature([key.SignatureSize]byte(f))
	if len(data) != 0 {
		return fmt.Errorf("agreementiroh: vote has %d trailing bytes", len(data))
	}
	return nil
}

// body is the proposal without its signature.
func (p Proposal) body() []byte {
	var buf []byte
	buf = appendU64(buf, p.Round)
	buf = append(buf, p.Block[:]...)
	id := p.Proposer.Bytes()
	buf = append(buf, id[:]...)
	buf = append(buf, p.VRFHash[:]...)
	buf = append(buf, p.Proof[:]...)
	return appendU64(buf, p.J)
}

func (p Proposal) signed() []byte {
	return append([]byte("agreementiroh/v1/proposal\n"), p.body()...)
}

// Sign fills in the proposal's signature.
func (p *Proposal) Sign(sk key.SecretKey) { p.Sig = sk.Sign(p.signed()) }

// Verify checks the proposal's signature and proposer sortition against the
// stake table and the round seed, and returns its priority. The lowest
// priority in a round wins.
func (p Proposal) Verify(stake Stake, params Params, seed [32]byte) ([32]byte, error) {
	var zero [32]byte
	if err := p.Proposer.PublicKey().Verify(p.signed(), p.Sig); err != nil {
		return zero, fmt.Errorf("agreementiroh: proposal signature: %w", err)
	}
	w := stake[p.Proposer]
	if w == 0 {
		return zero, fmt.Errorf("agreementiroh: proposal from unstaked account %v", p.Proposer.Short())
	}
	j, err := VerifySort(p.Proposer, p.VRFHash, p.Proof, seed, RoleProposer, p.Round, 0, params.TauProposer, w, stake.Total())
	if err != nil {
		return zero, err
	}
	if j != p.J || j == 0 {
		return zero, fmt.Errorf("agreementiroh: proposal claims %d sub-users, sortition gives %d", p.J, j)
	}
	priority, ok := Priority(p.VRFHash, j)
	if !ok {
		return zero, errors.New("agreementiroh: proposal was not selected")
	}
	return priority, nil
}

// MarshalBinary encodes the proposal.
func (p Proposal) MarshalBinary() ([]byte, error) {
	sig := p.Sig.Bytes()
	return append(p.body(), sig[:]...), nil
}

// UnmarshalBinary decodes a proposal encoded by MarshalBinary.
func (p *Proposal) UnmarshalBinary(data []byte) error {
	var (
		f   []byte
		err error
	)
	if p.Round, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: proposal round: %w", err)
	}
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: proposal block: %w", err)
	}
	p.Block = [32]byte(f)
	if f, data, err = readFixed(data, 32); err != nil {
		return fmt.Errorf("agreementiroh: proposal proposer: %w", err)
	}
	p.Proposer = key.UncheckedEndpointID([32]byte(f))
	if f, data, err = readFixed(data, vrf.OutputSize); err != nil {
		return fmt.Errorf("agreementiroh: proposal vrf hash: %w", err)
	}
	p.VRFHash = [vrf.OutputSize]byte(f)
	if f, data, err = readFixed(data, vrf.ProofSize); err != nil {
		return fmt.Errorf("agreementiroh: proposal proof: %w", err)
	}
	p.Proof = vrf.Proof(f)
	if p.J, data, err = readU64(data); err != nil {
		return fmt.Errorf("agreementiroh: proposal sub-users: %w", err)
	}
	if f, data, err = readFixed(data, key.SignatureSize); err != nil {
		return fmt.Errorf("agreementiroh: proposal signature: %w", err)
	}
	p.Sig = key.NewSignature([key.SignatureSize]byte(f))
	if len(data) != 0 {
		return fmt.Errorf("agreementiroh: proposal has %d trailing bytes", len(data))
	}
	return nil
}
