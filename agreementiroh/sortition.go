package agreementiroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
	"lukechampine.com/blake3"
)

// VRFKey derives an account's VRF key from its iroh endpoint secret key.
//
// RFC 9381's ECVRF-EDWARDS25519-SHA512-ELL2 key generation is Ed25519 key
// generation over the same seed, so the derived VRF public key is the
// endpoint id itself: a peer verifies a sortition proof knowing only who
// sent it. sortitioniroh derives its keys the same way.
func VRFKey(sk key.SecretKey) vrf.PrivateKey {
	seed := sk.Bytes()
	return vrf.NewKeyFromSeed(seed[:])
}

// A Stake table is the genesis distribution of stake units over accounts.
// It is fixed for the life of the log: there are no transfers.
type Stake map[key.EndpointID]uint64

// Total returns the sum of all stake units.
func (s Stake) Total() uint64 {
	var total uint64
	for _, w := range s {
		total += w
	}
	return total
}

// sortitionInput is the VRF message of one sortition draw. It binds the
// draw to the round seed, the role, the round, and the step, so a proof
// cannot be replayed into another draw.
func sortitionInput(seed [32]byte, role Role, round, step uint64) []byte {
	msg := make([]byte, 0, 32+32+1+8+8)
	msg = append(msg, "agreementiroh/v1/sortition\n"...)
	msg = append(msg, seed[:]...)
	msg = append(msg, byte(role))
	msg = binary.BigEndian.AppendUint64(msg, round)
	return binary.BigEndian.AppendUint64(msg, step)
}

// Sortition runs the paper's cryptographic sortition: it draws a VRF
// output over the round seed, the role, the round, and the step, and
// returns how many of the account's w stake units were selected for a
// committee of expected size tau drawn from total stake units.
//
// j is zero when the account was not selected, which is the common case.
func Sortition(sk vrf.PrivateKey, seed [32]byte, role Role, round, step, tau, w, total uint64) (hash [vrf.OutputSize]byte, proof vrf.Proof, j uint64, err error) {
	proof, err = sk.Prove(sortitionInput(seed, role, round, step))
	if err != nil {
		return hash, proof, 0, fmt.Errorf("agreementiroh: sortition prove: %w", err)
	}
	out, err := proof.Hash()
	if err != nil {
		return hash, proof, 0, fmt.Errorf("agreementiroh: sortition hash: %w", err)
	}
	return out, proof, SubUsers(out, tau, w, total), nil
}

// VerifySort verifies a sortition proof drawn by the account id and
// recomputes the number of selected sub-users. It returns an error if the
// proof does not verify or does not hash to hash.
func VerifySort(id key.EndpointID, hash [vrf.OutputSize]byte, proof vrf.Proof, seed [32]byte, role Role, round, step, tau, w, total uint64) (j uint64, err error) {
	idBytes := id.Bytes()
	pk, err := vrf.ParsePublicKey(idBytes[:])
	if err != nil {
		return 0, fmt.Errorf("agreementiroh: sortition key %v: %w", id.Short(), err)
	}
	out, err := vrf.Verify(pk, sortitionInput(seed, role, round, step), proof)
	if err != nil {
		return 0, fmt.Errorf("agreementiroh: verify sortition: %w", err)
	}
	if out != hash {
		return 0, errors.New("agreementiroh: sortition hash does not match proof")
	}
	return SubUsers(hash, tau, w, total), nil
}

// Priority returns the proposal priority of the best of j sub-users drawn
// with the VRF output hash: the smallest of the digests of hash and a
// sub-user index. Proposals are ordered by priority and the lowest wins.
func Priority(hash [vrf.OutputSize]byte, j uint64) ([32]byte, bool) {
	var best [32]byte
	if j == 0 {
		return best, false
	}
	for i := uint64(1); i <= j; i++ {
		var buf []byte
		buf = append(buf, "agreementiroh/v1/priority\n"...)
		buf = append(buf, hash[:]...)
		buf = binary.BigEndian.AppendUint64(buf, i)
		h := blake3.Sum256(buf)
		if i == 1 || string(h[:]) < string(best[:]) {
			best = h
		}
	}
	return best, true
}

// SubUsers returns how many of an account's w stake units a VRF output
// selects for a committee of expected size tau drawn from total units.
//
// It is the paper's Algorithm 1 inner loop: with p = tau/total, the count
// is the largest j whose binomial partial sums bracket the VRF output read
// as a binary fraction of the whole output space. The arithmetic is exact,
// over math/big rationals, so every node computes the same j; that costs
// O(w) big-rational operations, which is why this experiment keeps stakes
// small.
func SubUsers(hash [vrf.OutputSize]byte, tau, w, total uint64) uint64 {
	if w == 0 || total == 0 || tau == 0 {
		return 0
	}
	p := new(big.Rat).SetFrac(new(big.Int).SetUint64(tau), new(big.Int).SetUint64(total))
	one := big.NewRat(1, 1)
	if p.Cmp(one) >= 0 {
		return w
	}
	// x is the VRF output as a fraction of 2^(8*OutputSize).
	den := new(big.Int).Lsh(big.NewInt(1), 8*vrf.OutputSize)
	x := new(big.Rat).SetFrac(new(big.Int).SetBytes(hash[:]), den)

	q := new(big.Rat).Sub(one, p)
	ratio := new(big.Rat).Quo(p, q) // p/(1-p), the binomial term step
	term := ratPow(q, w)            // B(0; w, p) = (1-p)^w
	cum := new(big.Rat).Set(term)
	step := new(big.Rat)
	for j := uint64(0); j < w; j++ {
		if x.Cmp(cum) < 0 {
			return j
		}
		step.SetFrac(new(big.Int).SetUint64(w-j), new(big.Int).SetUint64(j+1))
		term.Mul(term, step)
		term.Mul(term, ratio)
		cum.Add(cum, term)
	}
	return w
}

// ratPow returns x**n by square-and-multiply.
func ratPow(x *big.Rat, n uint64) *big.Rat {
	result := big.NewRat(1, 1)
	base := new(big.Rat).Set(x)
	for n > 0 {
		if n&1 == 1 {
			result.Mul(result, base)
		}
		base.Mul(base, base)
		n >>= 1
	}
	return result
}
