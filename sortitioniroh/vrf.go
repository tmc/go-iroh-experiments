package sortitioniroh

import (
	"crypto/subtle"
	"fmt"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/vrf"
)

// SuiteECVRF names the VRF suite this package uses: RFC 9381
// ECVRF-EDWARDS25519-SHA512-ELL2. It is the Suite string of every record.
const SuiteECVRF = "ECVRF-EDWARDS25519-SHA512-ELL2"

// VRFKey derives the VRF key pair of an iroh endpoint from its secret key.
//
// Both libraries derive the public point the same way, by clamping the first
// half of SHA-512 over the 32-byte seed, so the returned public key is the
// endpoint's ed25519 public key: an endpoint id is also its VRF verification
// key and no key registration is needed. TestVRFKeyIsEndpointKey holds this.
func VRFKey(sk key.SecretKey) (vrf.PrivateKey, vrf.PublicKey) {
	seed := sk.Bytes()
	private := vrf.NewKeyFromSeed(seed[:])
	return private, private.PublicKey()
}

// Prove returns the VRF output and proof of sk over c's digest.
func Prove(sk key.SecretKey, c BeaconContext) (output, proof []byte, err error) {
	private, _ := VRFKey(sk)
	input := c.Digest()
	p, err := private.Prove(input[:])
	if err != nil {
		return nil, nil, fmt.Errorf("vrf prove: %w", err)
	}
	out, err := p.Hash()
	if err != nil {
		return nil, nil, fmt.Errorf("vrf output: %w", err)
	}
	return out[:], p[:], nil
}

// verifyOutput checks that proof is node's VRF proof over c's digest and that
// output is the value it hashes to.
func verifyOutput(node NodeID, c BeaconContext, output, proof []byte) error {
	if c.Suite != SuiteECVRF {
		return fmt.Errorf("%w: suite %q", ErrMalformed, c.Suite)
	}
	if len(output) != vrf.OutputSize {
		return fmt.Errorf("%w: vrf output size %d", ErrMalformed, len(output))
	}
	id, err := node.EndpointID()
	if err != nil {
		return err
	}
	pk := id.PublicKey().Bytes()
	public, err := vrf.ParsePublicKey(pk[:])
	if err != nil {
		return fmt.Errorf("%w: vrf public key: %v", ErrMalformed, err)
	}
	parsed, err := vrf.ParseProof(proof)
	if err != nil {
		return fmt.Errorf("%w: vrf proof: %v", ErrMalformed, err)
	}
	input := c.Digest()
	got, err := vrf.Verify(public, input[:], parsed)
	if err != nil {
		return fmt.Errorf("%w: vrf verify: %v", ErrMalformed, err)
	}
	if subtle.ConstantTimeCompare(got[:], output) != 1 {
		return fmt.Errorf("%w: vrf output does not match proof", ErrMalformed)
	}
	return nil
}

// sign returns sk's signature over msg.
func sign(sk key.SecretKey, msg []byte) []byte {
	sig := sk.Sign(msg)
	b := sig.Bytes()
	return b[:]
}

// verify checks a signature made by the endpoint named node.
func verify(node NodeID, msg, signature []byte) error {
	id, err := node.EndpointID()
	if err != nil {
		return err
	}
	sig, err := key.SignatureFromSlice(signature)
	if err != nil {
		return fmt.Errorf("%w: signature: %v", ErrMalformed, err)
	}
	if err := id.PublicKey().Verify(msg, sig); err != nil {
		return fmt.Errorf("%w: signature by %s: %v", ErrMalformed, node[:8], err)
	}
	return nil
}
