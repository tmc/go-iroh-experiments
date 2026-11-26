package timeiroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/tmc/go-iroh/key"
)

// NonceSize is the size of a timestamp nonce, in bytes.
const NonceSize = 32

// TimestampSize is the size of a marshaled [Timestamp], in bytes.
const TimestampSize = key.PublicKeySize + 8 + NonceSize + key.SignatureSize

// timestampHeader is the domain separator a timestamp signature covers.
const timestampHeader = "timeiroh/timestamp/v1\n"

// ErrInvalidTimestamp reports a timestamp whose signature does not verify
// under the witness key it names.
var ErrInvalidTimestamp = errors.New("timeiroh: invalid timestamp")

// A Timestamp is a witness statement that its clock read Time, in seconds
// since the Unix epoch, when it saw Nonce. A verified timestamp proves
// that, if the witness is honest, time is at least Time; a timestamp whose
// nonce the verifier chose itself also proves the reading was taken after
// the nonce was created. The zero Nonce marks an unsolicited timestamp,
// which bounds time but says nothing about when it was read.
type Timestamp struct {
	Witness key.EndpointID
	Time    int64
	Nonce   [NonceSize]byte
	Sig     key.Signature
}

// timestampMessage returns the bytes a timestamp signature covers: the
// header line, the decimal time, a newline, and the raw nonce.
func timestampMessage(sec int64, nonce [NonceSize]byte) []byte {
	msg := make([]byte, 0, len(timestampHeader)+24+NonceSize)
	msg = append(msg, timestampHeader...)
	msg = strconv.AppendInt(msg, sec, 10)
	msg = append(msg, '\n')
	return append(msg, nonce[:]...)
}

// Sign returns a timestamp signed by sk stating that the time is t, rounded
// down to a second, and that nonce was seen.
func Sign(sk key.SecretKey, t time.Time, nonce [NonceSize]byte) Timestamp {
	sec := t.Unix()
	return Timestamp{
		Witness: sk.Public().EndpointID(),
		Time:    sec,
		Nonce:   nonce,
		Sig:     sk.Sign(timestampMessage(sec, nonce)),
	}
}

// Verify reports whether the timestamp carries a valid signature by the
// witness it names. It returns ErrInvalidTimestamp on failure.
func (t Timestamp) Verify() error {
	if t.Witness.IsZero() {
		return fmt.Errorf("%w: zero witness key", ErrInvalidTimestamp)
	}
	if err := t.Witness.PublicKey().Verify(timestampMessage(t.Time, t.Nonce), t.Sig); err != nil {
		return fmt.Errorf("%w by %s: %w", ErrInvalidTimestamp, t.Witness.Short(), err)
	}
	return nil
}

// At returns the witnessed time in UTC.
func (t Timestamp) At() time.Time { return time.Unix(t.Time, 0).UTC() }

// String returns the witness, time, and whether a nonce is bound.
func (t Timestamp) String() string {
	if t.Nonce == [NonceSize]byte{} {
		return fmt.Sprintf("%s at %s", t.Witness.Short(), t.At().Format(time.RFC3339))
	}
	return fmt.Sprintf("%s at %s (nonce %x)", t.Witness.Short(), t.At().Format(time.RFC3339), t.Nonce[:4])
}

// MarshalBinary encodes the timestamp as TimestampSize bytes: the witness
// key, the time as a big-endian signed 64-bit integer, the nonce, and the
// signature. The encoding is deterministic.
func (t Timestamp) MarshalBinary() ([]byte, error) {
	if t.Witness.IsZero() {
		return nil, errors.New("timeiroh: marshal timestamp: zero witness key")
	}
	b := make([]byte, 0, TimestampSize)
	witness := t.Witness.Bytes()
	b = append(b, witness[:]...)
	b = binary.BigEndian.AppendUint64(b, uint64(t.Time))
	b = append(b, t.Nonce[:]...)
	sig := t.Sig.Bytes()
	return append(b, sig[:]...), nil
}

// UnmarshalBinary decodes a timestamp encoded by MarshalBinary. It checks
// the witness key is a valid curve point but does not verify the
// signature; use [Timestamp.Verify].
func (t *Timestamp) UnmarshalBinary(data []byte) error {
	if len(data) != TimestampSize {
		return fmt.Errorf("timeiroh: malformed timestamp: %d bytes, want %d", len(data), TimestampSize)
	}
	witness, err := key.EndpointIDFromSlice(data[:key.PublicKeySize])
	if err != nil {
		return fmt.Errorf("timeiroh: malformed timestamp: %w", err)
	}
	rest := data[key.PublicKeySize:]
	sig, err := key.SignatureFromSlice(rest[8+NonceSize:])
	if err != nil {
		return fmt.Errorf("timeiroh: malformed timestamp: %w", err)
	}
	t.Witness, t.Time, t.Sig = witness, int64(binary.BigEndian.Uint64(rest)), sig
	copy(t.Nonce[:], rest[8:])
	return nil
}
