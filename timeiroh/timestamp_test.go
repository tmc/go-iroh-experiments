package timeiroh

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/tmc/go-iroh/key"
)

// testKey returns a deterministic secret key for seed b.
func testKey(t *testing.T, b byte) key.SecretKey {
	t.Helper()
	var seed [key.SeedSize]byte
	for i := range seed {
		seed[i] = b + byte(i)
	}
	return key.NewSecretKey(seed)
}

func testNonce(b byte) [NonceSize]byte {
	var n [NonceSize]byte
	for i := range n {
		n[i] = b + byte(i)
	}
	return n
}

func TestTimestampSignVerify(t *testing.T) {
	sk := testKey(t, 1)
	at := time.Unix(1_700_000_000, 0)
	nonce := testNonce(9)

	ts := Sign(sk, at, nonce)
	if ts.Witness != sk.Public().EndpointID() {
		t.Errorf("Witness = %v, want %v", ts.Witness, sk.Public().EndpointID())
	}
	if ts.Time != at.Unix() {
		t.Errorf("Time = %d, want %d", ts.Time, at.Unix())
	}
	if !ts.At().Equal(at.UTC()) {
		t.Errorf("At() = %v, want %v", ts.At(), at.UTC())
	}
	if err := ts.Verify(); err != nil {
		t.Errorf("Verify() = %v, want nil", err)
	}
}

func TestTimestampTamper(t *testing.T) {
	sk := testKey(t, 2)
	other := testKey(t, 3)
	base := Sign(sk, time.Unix(1_700_000_000, 0), testNonce(1))

	tests := []struct {
		name   string
		damage func(*Timestamp)
	}{
		{"time moved forward", func(ts *Timestamp) { ts.Time++ }},
		{"time moved back", func(ts *Timestamp) { ts.Time-- }},
		{"different nonce", func(ts *Timestamp) { ts.Nonce = testNonce(2) }},
		{"nonce cleared", func(ts *Timestamp) { ts.Nonce = [NonceSize]byte{} }},
		{"another witness claimed", func(ts *Timestamp) { ts.Witness = other.Public().EndpointID() }},
		{"signature flipped", func(ts *Timestamp) {
			b := ts.Sig.Bytes()
			b[0] ^= 1
			ts.Sig = key.NewSignature(b)
		}},
		{"zero witness", func(ts *Timestamp) { ts.Witness = key.EndpointID{} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ts := base
			tt.damage(&ts)
			err := ts.Verify()
			if !errors.Is(err, ErrInvalidTimestamp) {
				t.Fatalf("Verify() = %v, want ErrInvalidTimestamp", err)
			}
		})
	}
}

// TestTimestampNonceBinding checks that a nonce chosen by the verifier is
// what makes a timestamp a freshness proof: the same witness at the same
// second signs differently for different nonces, and a signature made for
// one nonce does not carry over to another.
func TestTimestampNonceBinding(t *testing.T) {
	sk := testKey(t, 4)
	at := time.Unix(1_700_000_000, 0)

	a := Sign(sk, at, testNonce(1))
	b := Sign(sk, at, testNonce(2))
	if a.Sig.Equal(b.Sig) {
		t.Fatal("timestamps for different nonces share a signature")
	}
	swapped := a
	swapped.Nonce = b.Nonce
	if err := swapped.Verify(); !errors.Is(err, ErrInvalidTimestamp) {
		t.Fatalf("Verify() with a swapped nonce = %v, want ErrInvalidTimestamp", err)
	}
}

func TestTimestampMarshalBinary(t *testing.T) {
	sk := testKey(t, 5)
	ts := Sign(sk, time.Unix(1_700_000_000, 0), testNonce(7))

	data, err := ts.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != TimestampSize {
		t.Fatalf("marshaled %d bytes, want %d", len(data), TimestampSize)
	}
	again, err := ts.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(data, again) {
		t.Error("MarshalBinary is not deterministic")
	}

	var got Timestamp
	if err := got.UnmarshalBinary(data); err != nil {
		t.Fatal(err)
	}
	if got != ts {
		t.Errorf("round trip = %+v, want %+v", got, ts)
	}
	if err := got.Verify(); err != nil {
		t.Errorf("Verify() after round trip = %v", err)
	}
}

func TestTimestampUnmarshalBinaryErrors(t *testing.T) {
	sk := testKey(t, 6)
	good, err := Sign(sk, time.Unix(1, 0), testNonce(3)).MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(good)
	clear(bad[:key.PublicKeySize])
	bad[0] = 2 // not a valid Ed25519 curve point
	tests := []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"short", good[:TimestampSize-1]},
		{"long", append(bytes.Clone(good), 0)},
		{"bad witness key", bad},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var ts Timestamp
			if err := ts.UnmarshalBinary(tt.data); err == nil {
				t.Fatal("UnmarshalBinary = nil, want error")
			}
		})
	}
}

func TestTimestampMarshalZeroWitness(t *testing.T) {
	if _, err := (Timestamp{}).MarshalBinary(); err == nil {
		t.Fatal("MarshalBinary of the zero timestamp = nil, want error")
	}
}
