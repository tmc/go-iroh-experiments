package agreementiroh

import (
	"fmt"
	"math"
	"time"
)

// A Role names the sortition a VRF proof was drawn for. The role is part of
// the VRF input, so a proof drawn for one role never verifies as another.
type Role uint8

// Sortition roles.
const (
	RoleProposer  Role = 1 // block proposal; the lowest priority wins
	RoleCommittee Role = 2 // reduction, binary agreement, and final votes
)

// String returns the role's name.
func (r Role) String() string {
	switch r {
	case RoleProposer:
		return "proposer"
	case RoleCommittee:
		return "committee"
	}
	return fmt.Sprintf("Role(%d)", uint8(r))
}

// Protocol steps within a round. Steps 1 and 2 are the two reduction steps
// and binary agreement runs from StepBinary upward; StepFinal is far above
// any binary-agreement step so final votes never share a step number with
// them. Restarted attempts shift the whole range by attemptStride.
const (
	StepReduction1 uint64 = 1
	StepReduction2 uint64 = 2
	StepBinary     uint64 = 3
	StepFinal      uint64 = 1 << 32

	// attemptStride is the step distance between successive attempts at one
	// round. It exceeds any step an attempt can reach, so a node that
	// restarts binary agreement never votes twice at the same step.
	attemptStride uint64 = 1 << 16
)

// Params are the committee sizes, vote thresholds, and timings of one
// agreement instance. Every node of a log must use identical Params: the
// sizes and thresholds enter vote verification, and mismatched timings cost
// liveness. The zero Params is not usable; start from DefaultParams.
type Params struct {
	// TauProposer is the expected number of selected block proposers.
	TauProposer uint64
	// TauStep is the expected committee size of a reduction or binary
	// agreement step.
	TauStep uint64
	// TauFinal is the expected committee size of the final step.
	TauFinal uint64

	// TStep is the fraction of TauStep that carries a step.
	TStep float64
	// TFinal is the fraction of TauFinal that makes a block final.
	TFinal float64

	// MaxSteps bounds one attempt at binary agreement.
	MaxSteps int

	// LambdaProposal is how long a node collects block proposals.
	LambdaProposal time.Duration
	// LambdaBlock is the extra time the first reduction step allows for a
	// proposed block to arrive.
	LambdaBlock time.Duration
	// LambdaStep bounds waiting in every other step.
	LambdaStep time.Duration
}

// DefaultParams returns the toy parameters: the paper's vote thresholds
// with committees two orders of magnitude smaller than its, and timings
// short enough to watch a chain grow. The paper draws 26 proposers and a
// committee of 2000; three and twenty are the sizes this experiment runs
// at, which is why its committees are noisy.
func DefaultParams() Params {
	return Params{
		TauProposer:    3,
		TauStep:        20,
		TauFinal:       20,
		TStep:          0.685,
		TFinal:         0.74,
		MaxSteps:       10,
		LambdaProposal: 2 * time.Second,
		LambdaBlock:    2 * time.Second,
		LambdaStep:     2 * time.Second,
	}
}

// StepThreshold is the weighted vote count that carries a reduction or
// binary agreement step.
func (p Params) StepThreshold() uint64 { return threshold(p.TStep, p.TauStep) }

// FinalThreshold is the weighted vote count that makes a block final.
func (p Params) FinalThreshold() uint64 { return threshold(p.TFinal, p.TauFinal) }

// threshold is the paper's t*tau fraction rounded up to a whole vote, and
// never zero.
func threshold(t float64, tau uint64) uint64 {
	n := uint64(math.Ceil(t * float64(tau)))
	if n == 0 {
		return 1
	}
	return n
}

// Check reports whether the parameters are usable.
func (p Params) Check() error {
	switch {
	case p.TauProposer == 0 || p.TauStep == 0 || p.TauFinal == 0:
		return fmt.Errorf("agreementiroh: committee size is zero: %+v", p)
	case p.TStep <= 0.5 || p.TStep > 1 || p.TFinal <= 0.5 || p.TFinal > 1:
		return fmt.Errorf("agreementiroh: vote thresholds %g and %g outside (0.5, 1]", p.TStep, p.TFinal)
	case p.MaxSteps <= 0:
		return fmt.Errorf("agreementiroh: MaxSteps %d is not positive", p.MaxSteps)
	case p.LambdaProposal <= 0 || p.LambdaBlock <= 0 || p.LambdaStep <= 0:
		return fmt.Errorf("agreementiroh: non-positive timing in %+v", p)
	case uint64(p.MaxSteps)*4 >= attemptStride:
		return fmt.Errorf("agreementiroh: MaxSteps %d too large for the step space", p.MaxSteps)
	}
	return nil
}
