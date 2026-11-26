package notaryiroh

import (
	"errors"
	"fmt"

	"github.com/tmc/go-iroh/postcard"
	"golang.org/x/mod/sumdb/tlog"
)

// TicketVersion is the version byte of the tickets this package writes.
const TicketVersion = 1

// A TicketEntry is one log record together with its index and the proof
// that the log's checkpoint covers it.
type TicketEntry struct {
	Index  int64
	Record []byte
	Proof  tlog.RecordProof
}

// A Ticket is the proof an assessor needs offline: a signed log checkpoint,
// the submission for a cdhash, and the notary verdicts that admit it, each
// with an inclusion proof against that checkpoint. It is the counterpart of
// the notarization ticket stapled beside an Apple-notarized app, except
// that it is self-verifying: nothing has to be asked of a server.
type Ticket struct {
	Version    uint8
	CDHash     [32]byte
	Checkpoint []byte // signed checkpoint note, tlogiroh format
	Entries    []TicketEntry
}

// MarshalBinary encodes the ticket in postcard format.
func (t Ticket) MarshalBinary() ([]byte, error) {
	data, err := postcard.Marshal(t)
	if err != nil {
		return nil, fmt.Errorf("notaryiroh: encode ticket: %w", err)
	}
	return data, nil
}

// UnmarshalBinary decodes a ticket encoded by [Ticket.MarshalBinary].
func (t *Ticket) UnmarshalBinary(data []byte) error {
	if err := postcard.Unmarshal(data, t); err != nil {
		return fmt.Errorf("notaryiroh: decode ticket: %w", err)
	}
	if t.Version != TicketVersion {
		return fmt.Errorf("notaryiroh: ticket version %d, want %d", t.Version, TicketVersion)
	}
	return nil
}

// Records decodes and verifies the records the ticket carries, in ticket
// order. It does not check inclusion proofs; see [Assessor.Assess].
func (t Ticket) Records() ([]Record, error) {
	if len(t.Entries) == 0 {
		return nil, errors.New("notaryiroh: ticket has no entries")
	}
	records := make([]Record, len(t.Entries))
	for i, e := range t.Entries {
		r, err := ParseRecord(e.Record)
		if err != nil {
			return nil, fmt.Errorf("notaryiroh: ticket entry %d: %w", e.Index, err)
		}
		records[i] = r
	}
	return records, nil
}
