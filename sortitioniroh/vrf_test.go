package sortitioniroh

import (
	"bytes"
	"slices"
	"testing"

	"github.com/tmc/vrf"
)

// TestVRFKeyIsEndpointKey is the claim that makes key registration
// unnecessary: the VRF public key derived from an iroh endpoint's secret seed
// is the endpoint's own ed25519 public key, so an endpoint id is also its VRF
// verification key.
func TestVRFKeyIsEndpointKey(t *testing.T) {
	for _, name := range []string{"a", "b", "c"} {
		sk := testKey(name)
		_, public := VRFKey(sk)
		endpoint := sk.Public().Bytes()
		if !bytes.Equal(public[:], endpoint[:]) {
			t.Fatalf("vrf public key %x != endpoint key %x", public[:], endpoint[:])
		}
	}
}

func TestProofVerifiesAgainstEndpointID(t *testing.T) {
	b := newTestBeacon(t, 2)
	ctx := b.epoch.Context()
	output, proof, err := Prove(b.members[0], ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(output) != vrf.OutputSize || len(proof) != vrf.ProofSize {
		t.Fatalf("output %d bytes, proof %d bytes", len(output), len(proof))
	}
	if err := verifyOutput(b.node(0), ctx, output, proof); err != nil {
		t.Fatalf("proof does not verify against the endpoint id: %v", err)
	}

	tests := []struct {
		name    string
		node    NodeID
		ctx     BeaconContext
		output  []byte
		proof   []byte
		wantErr string
	}{
		{name: "tampered proof", node: b.node(0), ctx: ctx, output: output, proof: flip(proof), wantErr: "proof"},
		{name: "tampered output", node: b.node(0), ctx: ctx, output: flip(output), proof: proof, wantErr: "output"},
		{name: "another member's key", node: b.node(1), ctx: ctx, output: output, proof: proof, wantErr: "key"},
		{name: "another epoch", node: b.node(0), ctx: BeaconContext{Epoch: ctx.Epoch + 1, RosterDigest: ctx.RosterDigest, BeaconID: ctx.BeaconID, Suite: ctx.Suite}, output: output, proof: proof, wantErr: "epoch"},
		{name: "another suite", node: b.node(0), ctx: BeaconContext{Epoch: ctx.Epoch, RosterDigest: ctx.RosterDigest, BeaconID: ctx.BeaconID, Suite: "other"}, output: output, proof: proof, wantErr: "suite"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := verifyOutput(tt.node, tt.ctx, tt.output, tt.proof); err == nil {
				t.Fatalf("verifyOutput accepted %s", tt.wantErr)
			}
		})
	}
}

func TestSignatureIsByTheEndpoint(t *testing.T) {
	sk := testKey("signer")
	node := NewNodeID(sk.Public().EndpointID())
	msg := []byte("beacon output")
	signature := sign(sk, msg)
	if err := verify(node, msg, signature); err != nil {
		t.Fatal(err)
	}
	if err := verify(node, []byte("other"), signature); err == nil {
		t.Fatal("verify accepted a signature over other bytes")
	}
	if err := verify(NewNodeID(testKey("other").Public().EndpointID()), msg, signature); err == nil {
		t.Fatal("verify accepted another endpoint's signature")
	}
	if err := verify(node, msg, signature[:10]); err == nil {
		t.Fatal("verify accepted a truncated signature")
	}
}

func flip(b []byte) []byte {
	out := slices.Clone(b)
	out[0] ^= 1
	return out
}
