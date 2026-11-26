package notaryiroh

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// A Policy is what an assessor must be told out of band, the counterpart of
// the system policy database Gatekeeper consults: which log to trust, which
// witnesses must have cosigned its checkpoints, which notaries may vouch
// for a binary, and how many of each are required.
//
// Note keys are kept in their encoded form so a policy file round-trips;
// [Policy.Log] turns them into the tlogiroh policy that opens checkpoints.
// The zero Policy is not usable; parse one with [ParsePolicy].
type Policy struct {
	Origin      string          // log origin, the first line of its checkpoints
	OperatorKey string          // note verifier key the log operator signs checkpoints with
	WitnessKeys []string        // known witness note verifier keys
	WitnessK    int             // witness cosignatures a checkpoint needs
	Notaries    []key.PublicKey // known notary keys
	NotaryK     int             // allow verdicts a ticket needs
	MaxAge      time.Duration   // how stale the assessor's view of the log may be; 0 disables
}

// Log returns the tlogiroh policy that opens this log's checkpoints.
func (p Policy) Log() (tlogiroh.Policy, error) {
	operator, err := note.NewVerifier(p.OperatorKey)
	if err != nil {
		return tlogiroh.Policy{}, fmt.Errorf("notaryiroh: operator key: %w", err)
	}
	var witnesses []note.Verifier
	for _, k := range p.WitnessKeys {
		v, err := note.NewVerifier(k)
		if err != nil {
			return tlogiroh.Policy{}, fmt.Errorf("notaryiroh: witness key: %w", err)
		}
		witnesses = append(witnesses, v)
	}
	return tlogiroh.NewPolicy(p.Origin, operator, witnesses, p.WitnessK)
}

// HasNotary reports whether pub is one of the policy's notaries.
func (p Policy) HasNotary(pub [32]byte) bool {
	for _, n := range p.Notaries {
		if n.Bytes() == pub {
			return true
		}
	}
	return false
}

// ParsePolicy parses the policy file format: one "keyword value" directive
// per line, with blank lines and lines starting with # ignored.
//
//	origin     <log origin>                 (required)
//	operator   <note verifier key>          (required)
//	witness    <note verifier key>          (repeatable)
//	witness-k  <n>                          (default 0)
//	notary     <hex ed25519 public key>     (repeatable)
//	notary-k   <n>                          (default: every listed notary)
//	max-age    <hours>                      (default 0, meaning no limit)
func ParsePolicy(data []byte) (Policy, error) {
	var p Policy
	notaryK := -1
	line := 0
	for text := range strings.Lines(string(data)) {
		line++
		text = strings.TrimSpace(text)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		keyword, value, _ := strings.Cut(text, " ")
		value = strings.TrimSpace(value)
		var err error
		switch keyword {
		case "origin":
			p.Origin = value
		case "operator":
			if _, err = note.NewVerifier(value); err == nil {
				p.OperatorKey = value
			}
		case "witness":
			if _, err = note.NewVerifier(value); err == nil {
				p.WitnessKeys = append(p.WitnessKeys, value)
			}
		case "witness-k":
			p.WitnessK, err = strconv.Atoi(value)
		case "notary":
			var k key.PublicKey
			if k, err = key.ParsePublicKey(value); err == nil {
				p.Notaries = append(p.Notaries, k)
			}
		case "notary-k":
			notaryK, err = strconv.Atoi(value)
		case "max-age":
			var hours float64
			if hours, err = strconv.ParseFloat(value, 64); err == nil {
				p.MaxAge = time.Duration(hours * float64(time.Hour))
			}
		default:
			err = fmt.Errorf("unknown directive %q", keyword)
		}
		if err != nil {
			return Policy{}, fmt.Errorf("notaryiroh: policy line %d: %w", line, err)
		}
	}
	if notaryK < 0 {
		notaryK = len(p.Notaries)
	}
	p.NotaryK = notaryK
	if err := p.Check(); err != nil {
		return Policy{}, err
	}
	return p, nil
}

// MarshalText formats the policy in the form [ParsePolicy] reads.
func (p Policy) MarshalText() ([]byte, error) {
	if err := p.Check(); err != nil {
		return nil, err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "origin %s\n", p.Origin)
	fmt.Fprintf(&b, "operator %s\n", p.OperatorKey)
	for _, w := range p.WitnessKeys {
		fmt.Fprintf(&b, "witness %s\n", w)
	}
	fmt.Fprintf(&b, "witness-k %d\n", p.WitnessK)
	for _, n := range p.Notaries {
		fmt.Fprintf(&b, "notary %s\n", n)
	}
	fmt.Fprintf(&b, "notary-k %d\n", p.NotaryK)
	fmt.Fprintf(&b, "max-age %g\n", p.MaxAge.Hours())
	return []byte(b.String()), nil
}

// Check reports whether the policy is complete and internally consistent.
func (p Policy) Check() error {
	switch {
	case p.Origin == "":
		return errors.New("notaryiroh: policy has no origin")
	case p.OperatorKey == "":
		return errors.New("notaryiroh: policy has no operator key")
	case p.WitnessK < 0 || p.WitnessK > len(p.WitnessKeys):
		return fmt.Errorf("notaryiroh: witness threshold %d out of range for %d witnesses", p.WitnessK, len(p.WitnessKeys))
	case p.NotaryK < 1:
		return errors.New("notaryiroh: notary threshold must be at least 1")
	case p.NotaryK > len(p.Notaries):
		return fmt.Errorf("notaryiroh: notary threshold %d out of range for %d notaries", p.NotaryK, len(p.Notaries))
	case p.MaxAge < 0:
		return fmt.Errorf("notaryiroh: negative max age %v", p.MaxAge)
	}
	_, err := p.Log()
	return err
}
