package tlogiroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/mod/sumdb/note"
)

// ErrDomainMismatch indicates a consumption record whose signing domain
// line does not match the expected one.
var ErrDomainMismatch = errors.New("tlogiroh: signing domain mismatch")

// A Consumption is the statement that its signer claimed the single use of
// a lease under one signing domain. Signed consumptions are note messages
// whose text is the marshaled consumption.
//
// This is the minimum record that makes a consumption conflict checkable:
// it binds a lease identity to a signing domain and, through the note
// signature, to a consumer key. It deliberately carries no budget, worker
// binding, timestamp, or result, so a verified Consumption proves only that
// the signer said it consumed LeaseID under Domain. It proves nothing about
// when, whether the work ran, or whether the signer held the lease.
type Consumption struct {
	Domain  string // stable record name and wire major, such as "bountyiroh/lease/v1"
	LeaseID string // the lease whose single use is claimed
}

// MarshalText formats the consumption as a domain line and a lease line.
// It returns an error if either field is empty or contains a newline.
func (c Consumption) MarshalText() ([]byte, error) {
	if c.Domain == "" || strings.Contains(c.Domain, "\n") {
		return nil, fmt.Errorf("tlogiroh: invalid consumption domain %q", c.Domain)
	}
	if c.LeaseID == "" || strings.Contains(c.LeaseID, "\n") {
		return nil, fmt.Errorf("tlogiroh: invalid consumption lease %q", c.LeaseID)
	}
	return fmt.Appendf(nil, "%s\n%s\n", c.Domain, c.LeaseID), nil
}

// ParseConsumption parses the consumption format: a signing domain line and
// a lease identity line.
func ParseConsumption(text []byte) (Consumption, error) {
	s := string(text)
	if !strings.HasSuffix(s, "\n") {
		return Consumption{}, errors.New("tlogiroh: malformed consumption: missing final newline")
	}
	lines := strings.Split(strings.TrimSuffix(s, "\n"), "\n")
	if len(lines) != 2 {
		return Consumption{}, fmt.Errorf("tlogiroh: malformed consumption: %d lines, want 2", len(lines))
	}
	if lines[0] == "" {
		return Consumption{}, errors.New("tlogiroh: malformed consumption: empty domain")
	}
	if lines[1] == "" {
		return Consumption{}, errors.New("tlogiroh: malformed consumption: empty lease")
	}
	return Consumption{Domain: lines[0], LeaseID: lines[1]}, nil
}

// A ConsumptionConflict proves that two different consumers each claimed
// the single use of one lease: both messages verify against distinct
// admitted consumer keys, name the same signing domain, and name the same
// lease.
//
// This is not a fork. Neither signer contradicts itself, so no same-author
// fork checker — [VerifyEquivocation] included — reports anything on these
// inputs. The proof is evidence of a conflict and resolves nothing: it does
// not decide which consumer holds the lease, and a caller must retain both
// signed originals rather than prefer one.
type ConsumptionConflict struct {
	First  []byte // signed consumption note message
	Second []byte // conflicting signed consumption note message
}

// MarshalBinary encodes the proof for transmission or storage.
func (c ConsumptionConflict) MarshalBinary() ([]byte, error) {
	if len(c.First) == 0 || len(c.Second) == 0 {
		return nil, errors.New("tlogiroh: incomplete consumption conflict proof")
	}
	data := binary.AppendUvarint(nil, uint64(len(c.First)))
	data = append(data, c.First...)
	data = binary.AppendUvarint(data, uint64(len(c.Second)))
	data = append(data, c.Second...)
	return data, nil
}

// UnmarshalBinary decodes a proof encoded by MarshalBinary. It does not
// verify it; use VerifyConsumptionConflict.
func (c *ConsumptionConflict) UnmarshalBinary(data []byte) error {
	first, rest, err := readUvarintBytes(data)
	if err != nil {
		return fmt.Errorf("tlogiroh: malformed consumption conflict proof: %w", err)
	}
	second, rest, err := readUvarintBytes(rest)
	if err != nil || len(rest) != 0 {
		return errors.New("tlogiroh: malformed consumption conflict proof")
	}
	c.First, c.Second = first, second
	return nil
}

// VerifyConsumptionConflict checks the proof and returns the contested
// lease identity. It fails if either message does not verify against
// exactly one of the admitted consumers, if either names a different
// signing domain, if the two name different leases, or if both were signed
// by the same consumer. Same-author records at one lease are an
// equivocation or a replay, not a cross-worker consumption conflict.
func VerifyConsumptionConflict(c ConsumptionConflict, domain string, consumers note.Verifiers) (string, error) {
	first, firstKey, err := openConsumption(c.First, domain, consumers)
	if err != nil {
		return "", err
	}
	second, secondKey, err := openConsumption(c.Second, domain, consumers)
	if err != nil {
		return "", err
	}
	if firstKey == secondKey {
		return "", fmt.Errorf("tlogiroh: not a consumption conflict: both records signed by %s", firstKey.name)
	}
	if first.LeaseID != second.LeaseID {
		return "", fmt.Errorf("tlogiroh: not a consumption conflict: leases %q and %q differ", first.LeaseID, second.LeaseID)
	}
	return first.LeaseID, nil
}

// A consumerKey identifies the single note key that signed a consumption.
type consumerKey struct {
	name string
	hash uint32
}

// openConsumption verifies that msg is a consumption for domain carrying
// exactly one admitted consumer signature and parses it. A record carrying
// a signature from an unadmitted key is refused rather than counted as one
// consumer, so an unknown key cannot become a second signer.
func openConsumption(msg []byte, domain string, consumers note.Verifiers) (Consumption, consumerKey, error) {
	n, err := note.Open(msg, consumers)
	if err != nil {
		return Consumption{}, consumerKey{}, fmt.Errorf("tlogiroh: open consumption: %w", err)
	}
	if len(n.Sigs) != 1 {
		return Consumption{}, consumerKey{}, fmt.Errorf("tlogiroh: consumption carries %d admitted signatures, want 1", len(n.Sigs))
	}
	if len(n.UnverifiedSigs) != 0 {
		return Consumption{}, consumerKey{}, errors.New("tlogiroh: consumption carries a signature from an unadmitted key")
	}
	c, err := ParseConsumption([]byte(n.Text))
	if err != nil {
		return Consumption{}, consumerKey{}, err
	}
	if c.Domain != domain {
		return Consumption{}, consumerKey{}, fmt.Errorf("%w: consumption names %q, want %q", ErrDomainMismatch, c.Domain, domain)
	}
	return c, consumerKey{name: n.Sigs[0].Name, hash: n.Sigs[0].Hash}, nil
}
