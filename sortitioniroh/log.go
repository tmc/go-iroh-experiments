package sortitioniroh

import (
	"fmt"
	"slices"
)

// Audit log entries. Each entry of the tlogiroh log is one type byte followed
// by canonical records: the member outputs an epoch collected, the transcript
// they were finalized into, and each committee draw. Together they are enough
// to recompute an epoch from the log alone.
const (
	logOutput     = 0x01
	logTranscript = 0x02
	logSelection  = 0x03
)

// A Selection is one committee draw: the request that named it and the result
// it produced. Exclude records the members the request left out of the
// candidate set, so an auditor can rebuild that set.
type Selection struct {
	Request SelectionRequest
	Result  SelectionResult
	Exclude []NodeID
}

func encodeLogOutput(m MemberOutput) []byte {
	return append([]byte{logOutput}, m.Canonical()...)
}

func encodeLogTranscript(t Transcript) []byte {
	return append([]byte{logTranscript}, t.Canonical()...)
}

func encodeLogSelection(s Selection) []byte {
	e := encoder{b: []byte{logSelection}}
	e.u32(uint32(len(s.Exclude)))
	for _, node := range s.Exclude {
		e.string(string(node))
	}
	e.field(s.Request.Canonical())
	e.field(s.Result.Canonical())
	return e.b
}

// An Epoch is one epoch as recovered from the audit log.
type Epoch struct {
	Transcript Transcript
	Outputs    []MemberOutput
	Selections []Selection
}

// Audit recomputes one epoch from audit log entries and the roster it ran
// against. It rebuilds the transcript from the logged outputs and checks that
// it matches the logged one byte for byte, then redraws every committee and
// checks that it matches the logged result. Entries for other epochs, and
// entries it cannot parse, are ignored.
//
// Audit is what makes the beacon checkable after the fact: it needs no live
// peer, only the log.
func Audit(roster Roster, epoch uint64, entries [][]byte) (Epoch, error) {
	var out Epoch
	var transcript *Transcript
	for _, entry := range entries {
		if len(entry) < 2 {
			continue
		}
		switch entry[0] {
		case logOutput:
			m, err := ParseMemberOutput(entry[1:])
			if err != nil || m.Epoch != epoch {
				continue
			}
			out.Outputs = append(out.Outputs, m)
		case logTranscript:
			t, err := ParseTranscript(entry[1:])
			if err != nil || t.Epoch != epoch {
				continue
			}
			transcript = &t
		case logSelection:
			s, err := decodeLogSelection(entry[1:])
			if err != nil || s.Request.Epoch != epoch {
				continue
			}
			out.Selections = append(out.Selections, s)
		}
	}
	if transcript == nil {
		return Epoch{}, fmt.Errorf("%w: log holds no transcript for epoch %d", ErrNoEpoch, epoch)
	}
	out.Transcript = *transcript
	if err := Verify(out.Transcript, out.Outputs, roster); err != nil {
		return Epoch{}, fmt.Errorf("audit epoch %d: %w", epoch, err)
	}
	for _, s := range out.Selections {
		want, candidates, err := Request(out.Transcript, s.Request.Purpose, int(s.Request.Required), s.Exclude)
		if err != nil {
			return Epoch{}, fmt.Errorf("audit epoch %d: %w", epoch, err)
		}
		if want.Digest() != s.Request.Digest() {
			return Epoch{}, fmt.Errorf("%w: logged request for %q is not the derived one", ErrMalformed, s.Request.Purpose)
		}
		result, err := Select(out.Transcript, s.Request, candidates)
		if err != nil {
			return Epoch{}, fmt.Errorf("audit epoch %d: %w", epoch, err)
		}
		if !slices.Equal(result.Selected, s.Result.Selected) || result.Digest() != s.Result.Digest() {
			return Epoch{}, fmt.Errorf("%w: recomputed committee for %q differs", ErrMalformed, s.Request.Purpose)
		}
	}
	return out, nil
}

func decodeLogSelection(b []byte) (Selection, error) {
	d := decoder{b: b}
	n := d.count()
	if d.err != nil {
		return Selection{}, d.err
	}
	s := Selection{Exclude: make([]NodeID, n)}
	for i := range s.Exclude {
		s.Exclude[i] = NodeID(d.string())
	}
	request, result := d.field(), d.field()
	if err := d.done(); err != nil {
		return Selection{}, err
	}
	var err error
	if s.Request, err = ParseSelectionRequest(request); err != nil {
		return Selection{}, err
	}
	if s.Result, err = ParseSelectionResult(result); err != nil {
		return Selection{}, err
	}
	return s, nil
}
