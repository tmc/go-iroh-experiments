package timeiroh

import (
	"fmt"
	"time"

	"github.com/tmc/go-iroh/key"
)

// An Interval is what a witnessed chain says about a position: the tick at
// Index was computed after the time witnessed at FromIndex and before the
// time witnessed at ToIndex, and reaching it cost at least Hashes
// sequential hash evaluations after From.
//
// From and To are readings of two witness clocks, which nothing
// synchronizes. To before From means those two witnesses disagree by more
// than the interval between the pins, which is a fact about the witness
// set, not about the chain.
type Interval struct {
	Index     uint64
	From      time.Time
	To        time.Time
	FromIndex uint64
	ToIndex   uint64
	Hashes    uint64
}

// String renders the interval as the statement it makes.
func (v Interval) String() string {
	return fmt.Sprintf("index %d between %s and %s, at least %d sequential hashes after the first",
		v.Index, v.From.Format(time.RFC3339), v.To.Format(time.RFC3339), v.Hashes)
}

// Pins returns the timestamps recorded as events in the chain that verify
// and name one of the given witnesses, in chain order. It is the usual way
// to build the timestamps argument of [Locate] from a chain a verifier
// holds.
func Pins(chain []Entry, witnesses []key.EndpointID) []Timestamp {
	known := make(map[key.EndpointID]bool, len(witnesses))
	for _, id := range witnesses {
		known[id] = true
	}
	var out []Timestamp
	for _, e := range chain {
		if len(e.Event) != TimestampSize {
			continue
		}
		var ts Timestamp
		if err := ts.UnmarshalBinary(e.Event); err != nil {
			continue
		}
		if !known[ts.Witness] || ts.Verify() != nil {
			continue
		}
		out = append(out, ts)
	}
	return out
}

// Locate returns the witnessed wall-time interval bracketing chain
// position i. The timestamps are the witnessed times the caller accepts;
// those of them recorded as events in the chain pin positions to wall
// time, and the nearest pin on each side of i bounds it. Locate reports an
// error when the chain carries no accepted timestamp on one side. It
// verifies the timestamps it uses but not the chain itself: rehash that
// with [VerifyChain] first.
func Locate(chain []Entry, timestamps []Timestamp, i uint64) (Interval, error) {
	accepted := make(map[string]Timestamp, len(timestamps))
	for _, ts := range timestamps {
		if err := ts.Verify(); err != nil {
			return Interval{}, err
		}
		data, err := ts.MarshalBinary()
		if err != nil {
			return Interval{}, err
		}
		accepted[string(data)] = ts
	}
	var before, after *pin
	for _, e := range chain {
		if len(e.Event) != TimestampSize {
			continue
		}
		ts, ok := accepted[string(e.Event)]
		if !ok {
			continue
		}
		p := pin{index: e.Index, at: ts.At()}
		if e.Index <= i {
			before = &p
			continue
		}
		after = &p
		break
	}
	switch {
	case before == nil && after == nil:
		return Interval{}, fmt.Errorf("timeiroh: locate index %d: chain records no accepted witness timestamp", i)
	case before == nil:
		return Interval{}, fmt.Errorf("timeiroh: locate index %d: no witnessed timestamp at or before it, earliest is index %d", i, after.index)
	case after == nil:
		return Interval{}, fmt.Errorf("timeiroh: locate index %d: no witnessed timestamp after it, latest is index %d", i, before.index)
	}
	return Interval{
		Index:     i,
		From:      before.at,
		To:        after.at,
		FromIndex: before.index,
		ToIndex:   after.index,
		Hashes:    i - before.index,
	}, nil
}

// pin is a chain position holding an accepted witness timestamp.
type pin struct {
	index uint64
	at    time.Time
}
