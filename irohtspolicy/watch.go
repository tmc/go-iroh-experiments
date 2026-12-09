package irohtspolicy

import (
	"context"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

// Watch re-checks every live connection every Recheck, and at once when
// Changes signals, until ctx is done. It returns ctx.Err().
//
// The tailnet reports no event when a grant is edited, so the timer is
// the revocation mechanism: a policy change reaches live connections
// within the control server's push delay plus Recheck. Changes only
// brings a re-check forward, and Watch is correct without it.
//
// A re-check closes, with [irohtailnet.RejectCode], a connection whose
// peer WhoIs no longer names or names as another device, and an accepted
// connection whose grant no longer allows its ALPN. A dialed connection
// only has its grant replaced.
func (p *Policy) Watch(ctx context.Context) error {
	every := p.Recheck
	if every <= 0 {
		every = defaultRecheck
	}
	t := time.NewTicker(every)
	defer t.Stop()
	var changes <-chan struct{}
	if p.Changes != nil {
		ch, err := p.Changes(ctx)
		if err != nil {
			p.logf("irohtspolicy: no change events, re-checking every %v: %v", every, err)
		} else {
			changes = ch
		}
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
		}
		p.recheck(ctx)
	}
}

// recheck judges every live connection again.
func (p *Policy) recheck(ctx context.Context) {
	p.mu.Lock()
	states := make([]*connState, 0, len(p.conns))
	for _, st := range p.conns {
		states = append(states, st)
	}
	p.mu.Unlock()
	for _, st := range states {
		if ctx.Err() != nil {
			return
		}
		if reason := p.recheckOne(ctx, st); reason != "" {
			p.logf("irohtspolicy: close %s %s from %s: %s", st.side, st.alpn, st.addr, reason)
			st.conn.CloseWithError(irohtailnet.RejectCode, reason)
		}
	}
}

// recheckOne judges st again and returns why it must close, or "".
func (p *Policy) recheckOne(ctx context.Context, st *connState) string {
	if st.bound {
		if p.Binder == nil {
			return "mode B is off"
		}
		if _, err := p.Binder.lookup(st.remote); err != nil {
			return err.Error()
		}
	}
	id, g, err := p.judge(ctx, st.addr)
	if err != nil {
		if ctx.Err() != nil {
			return "" // Watch is stopping; the lookup did not fail
		}
		return err.Error()
	}
	st.mu.Lock()
	was := st.id
	st.mu.Unlock()
	if id.StableID != was.StableID {
		return "address now belongs to another device"
	}
	if st.side == iroh.SideServer && !g.Allows(Request{ALPN: st.alpn}) {
		return describe(id) + " no longer holds a grant for " + st.alpn
	}
	st.set(id, g)
	return ""
}

// BusChanges returns a [Policy.Changes] function that signals whenever
// lc's IPN bus reports a peer added, changed or removed, or a change to
// this node. Those catch a device removed, retagged or expired, not a
// grant edit, which only [Policy.Watch]'s timer catches.
//
// WatchIPNBus is not a stable Tailscale API, so a Policy must stay
// correct without it.
func BusChanges(lc *local.Client) func(context.Context) (<-chan struct{}, error) {
	return func(ctx context.Context) (<-chan struct{}, error) {
		w, err := lc.WatchIPNBus(ctx, ipn.NotifyPeerChanges)
		if err != nil {
			return nil, err
		}
		ch := make(chan struct{}, 1)
		go func() {
			defer close(ch)
			defer w.Close()
			for {
				n, err := w.Next()
				if err != nil {
					return
				}
				if len(n.PeersChanged) == 0 && len(n.PeersRemoved) == 0 && n.SelfChange == nil {
					continue
				}
				select {
				case ch <- struct{}{}:
				default: // a re-check is already pending
				}
			}
		}()
		return ch, nil
	}
}
