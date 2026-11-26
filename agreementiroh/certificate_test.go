package agreementiroh

import (
	"errors"
	"testing"

	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// makeCertificate draws real final-step votes from the first n accounts of
// the genesis and returns the certificate they make for value.
func makeCertificate(t *testing.T, g Genesis, p Params, n int, round uint64, seed, value [32]byte) Certificate {
	t.Helper()
	cert := Certificate{Round: round, Seed: seed, Block: value}
	for i := range n {
		sk := testKey(i)
		id := sk.Public().EndpointID()
		hash, proof, j, err := Sortition(VRFKey(sk), seed, RoleCommittee, round, StepFinal, p.TauFinal, g.Stake[id], g.Total())
		if err != nil {
			t.Fatal(err)
		}
		if j == 0 {
			continue
		}
		v := Vote{Round: round, Step: StepFinal, Value: value, Voter: id, VRFHash: hash, Proof: proof, J: j}
		v.Sign(sk)
		cert.Votes = append(cert.Votes, v)
	}
	return cert
}

func certificateFixture(t *testing.T) (Genesis, Params, Certificate, [32]byte) {
	t.Helper()
	g := testGenesis(10, 100)
	p := testParams()
	p.TauStep, p.TauFinal = 200, 200
	var seed, value [32]byte
	seed[0], value[0] = 7, 11
	cert := makeCertificate(t, g, p, 10, 3, seed, value)
	if err := VerifyCertificate(g.Stake, p, cert, value); err != nil {
		t.Fatalf("fixture certificate does not verify: %v", err)
	}
	return g, p, cert, value
}

func TestVerifyCertificate(t *testing.T) {
	g, p, valid, value := certificateFixture(t)

	tests := []struct {
		name  string
		cert  func() Certificate
		block [32]byte
		want  error
	}{
		{
			name:  "another block",
			cert:  func() Certificate { return valid },
			block: [32]byte{1},
		},
		{
			name: "undersized",
			cert: func() Certificate {
				c := valid
				c.Votes = c.Votes[:2]
				return c
			},
			block: value,
			want:  ErrThreshold,
		},
		{
			name: "wrong round",
			cert: func() Certificate {
				c := valid
				c.Round = valid.Round + 1
				return c
			},
			block: value,
		},
		{
			name: "wrong step",
			cert: func() Certificate {
				c := valid
				c.Votes = append([]Vote(nil), valid.Votes...)
				c.Votes[0].Step = StepReduction1
				return c
			},
			block: value,
		},
		{
			name: "forged signature",
			cert: func() Certificate {
				c := valid
				c.Votes = append([]Vote(nil), valid.Votes...)
				sig := c.Votes[0].Sig.Bytes()
				sig[0] ^= 0xff
				c.Votes[0].Sig = keySignature(sig)
				return c
			},
			block: value,
		},
		{
			name: "inflated weight",
			cert: func() Certificate {
				c := valid
				c.Votes = append([]Vote(nil), valid.Votes...)
				c.Votes[0].J *= 2
				return c
			},
			block: value,
		},
		{
			name: "double counted account",
			cert: func() Certificate {
				c := valid
				c.Votes = append(append([]Vote(nil), valid.Votes...), valid.Votes[0])
				return c
			},
			block: value,
		},
		{
			name: "unstaked voter",
			cert: func() Certificate {
				c := valid
				c.Votes = append([]Vote(nil), valid.Votes...)
				sk := testKey(99)
				v := c.Votes[0]
				v.Voter = sk.Public().EndpointID()
				v.Sign(sk)
				c.Votes[0] = v
				return c
			},
			block: value,
		},
		{
			name: "another seed",
			cert: func() Certificate {
				c := valid
				c.Seed = [32]byte{42}
				return c
			},
			block: value,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := VerifyCertificate(g.Stake, p, tt.cert(), tt.block)
			if err == nil {
				t.Fatal("certificate accepted")
			}
			if tt.want != nil && !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestCertificateRoundTrip(t *testing.T) {
	g, p, valid, value := certificateFixture(t)
	data, err := valid.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	var got Certificate
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if err := VerifyCertificate(g.Stake, p, got, value); err != nil {
		t.Fatalf("decoded certificate does not verify: %v", err)
	}
	if err := got.UnmarshalBinary(append(data, 0)); err == nil {
		t.Fatal("trailing bytes accepted")
	}
}

// TestCheckpointCosignature exercises the adapter that lets a tlogiroh
// client consume the log: a node that verified a certificate cosigns the
// checkpoint, and a K=1 policy accepts it.
func TestCheckpointCosignature(t *testing.T) {
	g := testGenesis(3, 100)
	sk := testKey(0)
	checkpoint := []byte(g.Origin() + "\n0\n" + emptyRootBase64 + "\n")

	msg, err := SignCheckpoint(g, sk, checkpoint)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := Policy(g, 1)
	if err != nil {
		t.Fatal(err)
	}
	cp, err := policy.Open(msg)
	if err != nil {
		t.Fatalf("policy rejected the cosigned checkpoint: %v", err)
	}
	if cp.Origin != g.Origin() {
		t.Fatalf("origin = %q, want %q", cp.Origin, g.Origin())
	}

	// An account outside the genesis is not a witness of this log.
	outsider, err := AccountVerifier(g, testKey(99).Public().EndpointID())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := note.Open(msg, note.VerifierList(outsider)); err == nil {
		t.Fatal("an outsider verified the checkpoint")
	}
	strict, err := Policy(g, 2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := strict.Open(msg); err == nil {
		t.Fatal("a two-cosignature policy accepted one cosignature")
	}
}

// emptyRootBase64 is the base64 tlog hash of the empty tree, the root the
// ledger publishes before any block commits an entry.
const emptyRootBase64 = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="

// keySignature rebuilds a signature from its bytes.
func keySignature(b [64]byte) key.Signature { return key.NewSignature(b) }

// TestVerifyChain covers the rule that finalizes a tentative block: a
// certificate for a descendant, plus the Prev links back to it, plus a
// seed derived from the chain rather than taken from the certificate.
func TestVerifyChain(t *testing.T) {
	g := testGenesis(10, 100)
	p := testParams()
	p.TauStep, p.TauFinal = 200, 200

	checkpoint := []byte("a\n0\n" + emptyRootBase64 + "\n")
	chain := []Block{{Round: 1, Prev: g.Hash(), Seed: [32]byte{1}, Checkpoint: checkpoint}}
	for round := uint64(2); round <= 3; round++ {
		chain = append(chain, Block{
			Round:      round,
			Prev:       chain[len(chain)-1].Hash(),
			Seed:       [32]byte{byte(round)},
			Checkpoint: checkpoint,
		})
	}
	// Round three was drawn against the seed round two established.
	cert := makeCertificate(t, g, p, 10, 3, chain[1].Seed, chain[2].Hash())

	if err := VerifyChain(g, p, cert, chain); err != nil {
		t.Fatalf("valid chain rejected: %v", err)
	}
	if err := VerifyChain(g, p, cert, nil); err == nil {
		t.Fatal("empty chain accepted")
	}
	if err := VerifyChain(g, p, cert, chain[2:]); err == nil {
		t.Fatal("an unanchored single block was accepted")
	}
	if err := VerifyChain(g, p, cert, chain[:2]); err == nil {
		t.Fatal("a certificate for a descendant certified a shorter chain")
	}

	broken := append([]Block(nil), chain...)
	broken[1].Prev = [32]byte{1}
	if err := VerifyChain(g, p, cert, broken); err == nil {
		t.Fatal("a chain with a broken link was accepted")
	}
	unrooted := append([]Block(nil), chain...)
	unrooted[0].Prev = [32]byte{7}
	if err := VerifyChain(g, p, cert, unrooted); err == nil {
		t.Fatal("a chain that does not start at the genesis was accepted")
	}

	// A certificate drawn against a seed the chain does not establish is
	// the seed-grinding attack, and must be refused.
	var forged [32]byte
	forged[0] = 0xaa
	ground := makeCertificate(t, g, p, 10, 3, forged, chain[2].Hash())
	if err := VerifyCertificate(g.Stake, p, ground, chain[2].Hash()); err != nil {
		t.Fatalf("fixture for the ground certificate does not verify on its own terms: %v", err)
	}
	if err := VerifyChain(g, p, ground, chain); err == nil {
		t.Fatal("a certificate naming another seed was accepted")
	}
}
