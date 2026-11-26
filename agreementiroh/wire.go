package agreementiroh

import (
	"encoding/binary"
	"errors"
)

// errShort reports a truncated encoding. Decoders wrap it with the field
// they were reading.
var errShort = errors.New("short buffer")

func appendU64(b []byte, v uint64) []byte { return binary.BigEndian.AppendUint64(b, v) }

// appendBytes appends p with a 32-bit length prefix.
func appendBytes(b, p []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(p)))
	return append(b, p...)
}

func readU64(b []byte) (uint64, []byte, error) {
	if len(b) < 8 {
		return 0, nil, errShort
	}
	return binary.BigEndian.Uint64(b), b[8:], nil
}

func readU32(b []byte) (uint32, []byte, error) {
	if len(b) < 4 {
		return 0, nil, errShort
	}
	return binary.BigEndian.Uint32(b), b[4:], nil
}

// readFixed splits n leading bytes off b. n is compared as a uint64 so a
// length read off the wire cannot wrap into a negative int.
func readFixed(b []byte, n uint64) ([]byte, []byte, error) {
	if uint64(len(b)) < n {
		return nil, nil, errShort
	}
	return b[:n], b[n:], nil
}

// readBytes reads a 32-bit length-prefixed byte string.
func readBytes(b []byte) ([]byte, []byte, error) {
	n, b, err := readU32(b)
	if err != nil {
		return nil, nil, err
	}
	return readFixed(b, uint64(n))
}
