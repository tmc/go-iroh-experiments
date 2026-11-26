package agreementiroh

import (
	"encoding/binary"
	"math/big"
	"testing"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
)

// testKey returns the deterministic secret key of test account i.
func testKey(i int) key.SecretKey {
	var seed [32]byte
	seed[0] = byte(i + 1)
	copy(seed[1:], "agreementiroh test account")
	return key.NewSecretKey(seed)
}

func TestVRFKeyIsEndpointKey(t *testing.T) {
	for i := range 4 {
		sk := testKey(i)
		vk := VRFKey(sk)
		if got, want := vk.PublicKey(), vrf.PublicKey(sk.Public().Bytes()); got != want {
			t.Fatalf("account %d: VRF public key %x, endpoint key %x", i, got, want)
		}
	}
}

// binomialCDF is an independent statement of the paper's selection rule:
// the cumulative binomial sum Σ_{k<=j} C(w,k) p^k (1-p)^(w-k), computed from
// exact binomial coefficients rather than by the ratio recurrence SubUsers
// uses.
func binomialCDF(j, w uint64, p *big.Rat) *big.Rat {
	sum := new(big.Rat)
	q := new(big.Rat).Sub(big.NewRat(1, 1), p)
	for k := uint64(0); k <= j && k <= w; k++ {
		c := new(big.Int).Binomial(int64(w), int64(k))
		term := new(big.Rat).SetInt(c)
		term.Mul(term, ratPow(p, k))
		term.Mul(term, ratPow(q, w-k))
		sum.Add(sum, term)
	}
	return sum
}

func TestSubUsersMatchesBinomial(t *testing.T) {
	tests := []struct {
		name          string
		tau, w, total uint64
	}{
		{"small committee", 20, 100, 1000},
		{"whole stake", 3, 10, 10},
		{"single unit", 20, 1, 1000},
		{"heavy account", 20, 500, 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := new(big.Rat).SetFrac(new(big.Int).SetUint64(tt.tau), new(big.Int).SetUint64(tt.total))
			den := new(big.Int).Lsh(big.NewInt(1), 8*vrf.OutputSize)
			for trial := range 32 {
				var hash [vrf.OutputSize]byte
				binary.BigEndian.PutUint64(hash[:8], uint64(trial)*0x0807060504030201)
				hash[8] = byte(trial * 7)
				x := new(big.Rat).SetFrac(new(big.Int).SetBytes(hash[:]), den)
				j := SubUsers(hash, tt.tau, tt.w, tt.total)
				if j > 0 && x.Cmp(binomialCDF(j-1, tt.w, p)) < 0 {
					t.Fatalf("trial %d: j = %d but the output is below the CDF at j-1", trial, j)
				}
				if j < tt.w && x.Cmp(binomialCDF(j, tt.w, p)) >= 0 {
					t.Fatalf("trial %d: j = %d but the output is at or above the CDF at j", trial, j)
				}
			}
		})
	}
}

func TestSubUsersZeroStakeNeverSelected(t *testing.T) {
	var hash [vrf.OutputSize]byte
	for i := range hash {
		hash[i] = 0xff
	}
	if j := SubUsers(hash, 20, 0, 1000); j != 0 {
		t.Fatalf("zero stake selected %d sub-users", j)
	}
	if j := SubUsers(hash, 0, 100, 1000); j != 0 {
		t.Fatalf("zero committee selected %d sub-users", j)
	}
}

// TestSortitionExpectedCommitteeSize draws many seeds and checks that the
// committee is the expected size on average. The bound is loose: this is a
// sanity check on the selection rule, not a statistical test.
func TestSortitionExpectedCommitteeSize(t *testing.T) {
	const (
		accounts = 10
		stake    = 100
		tau      = 20
		rounds   = 40
	)
	total := uint64(accounts * stake)
	keys := make([]vrf.PrivateKey, accounts)
	for i := range keys {
		keys[i] = VRFKey(testKey(i))
	}
	var selected uint64
	for round := range uint64(rounds) {
		var seed [32]byte
		binary.BigEndian.PutUint64(seed[:8], round)
		for _, sk := range keys {
			_, _, j, err := Sortition(sk, seed, RoleCommittee, round, StepReduction1, tau, stake, total)
			if err != nil {
				t.Fatal(err)
			}
			selected += j
		}
	}
	mean := float64(selected) / rounds
	if mean < tau/2 || mean > tau*3/2 {
		t.Fatalf("mean committee size %.1f, want near %d", mean, tau)
	}
}

func TestVerifySortRecomputes(t *testing.T) {
	sk := testKey(0)
	id := sk.Public().EndpointID()
	vk := VRFKey(sk)
	var seed [32]byte
	seed[0] = 9
	for round := range uint64(8) {
		hash, proof, j, err := Sortition(vk, seed, RoleCommittee, round, StepReduction1, 20, 100, 1000)
		if err != nil {
			t.Fatal(err)
		}
		got, err := VerifySort(id, hash, proof, seed, RoleCommittee, round, StepReduction1, 20, 100, 1000)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if got != j {
			t.Fatalf("round %d: VerifySort gives %d sub-users, Sortition gave %d", round, got, j)
		}
	}
}

func TestSortitionBoundToRoleRoundStep(t *testing.T) {
	sk := testKey(1)
	id := sk.Public().EndpointID()
	vk := VRFKey(sk)
	var seed [32]byte
	seed[0] = 3
	hash, proof, _, err := Sortition(vk, seed, RoleCommittee, 5, StepReduction1, 20, 100, 1000)
	if err != nil {
		t.Fatal(err)
	}
	var other [32]byte
	other[0] = 4
	tests := []struct {
		name  string
		seed  [32]byte
		role  Role
		round uint64
		step  uint64
	}{
		{"another seed", other, RoleCommittee, 5, StepReduction1},
		{"another role", seed, RoleProposer, 5, StepReduction1},
		{"another round", seed, RoleCommittee, 6, StepReduction1},
		{"another step", seed, RoleCommittee, 5, StepReduction2},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := VerifySort(id, hash, proof, tt.seed, tt.role, tt.round, tt.step, 20, 100, 1000); err == nil {
				t.Fatal("proof verified outside the draw it was made for")
			}
		})
	}
}

func TestPriorityOrdersSubUsers(t *testing.T) {
	var hash [vrf.OutputSize]byte
	hash[0] = 0x42
	if _, ok := Priority(hash, 0); ok {
		t.Fatal("unselected account has a priority")
	}
	one, _ := Priority(hash, 1)
	many, _ := Priority(hash, 5)
	if string(many[:]) > string(one[:]) {
		t.Fatal("more sub-users gave a worse priority")
	}
}
