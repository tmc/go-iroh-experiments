package irohtspolicy

import (
	"context"
	"math/rand/v2"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
)

// Presets for Policy.Recheck. A re-check costs one WhoIs per peer device
// with live connections, however many connections it has: a LocalAPI
// call that tailscaled answers from its current netmap and packet filter
// in memory, with no network traffic. A Policy with no live connections
// does no work at all.
const (
	// RecheckStrict re-checks every 5 seconds.
	RecheckStrict = 5 * time.Second
	// RecheckDefault re-checks every 30 seconds, as often as
	// irohtailnet.Directory refreshes.
	RecheckDefault = 30 * time.Second
	// RecheckRelaxed re-checks every 5 minutes.
	RecheckRelaxed = 5 * time.Minute
	// RecheckHandshakeOnly never re-checks: a connection keeps the
	// grant it had at its handshake until it closes, and Watch returns
	// at once.
	RecheckHandshakeOnly time.Duration = -1
)

// Watch re-checks every live connection about every Recheck, and at once
// when Changes signals, until ctx is done. It returns ctx.Err(), or nil
// at once for RecheckHandshakeOnly.
//
// The tailnet reports no event when a grant is edited, so the timer is
// the revocation mechanism: a policy change reaches live connections
// within the control server's push delay plus Recheck (plus up to a tenth
// of it, the jitter that keeps devices from re-checking in step).
// Changes only brings a re-check forward, never to within 5 seconds of
// the last one, and Watch is correct without it. While there are no live connections Watch sleeps; it wakes when one
// is admitted.
//
// A re-check closes, with [irohtailnet.RejectCode], a connection whose
// peer WhoIs no longer names or names as another device, and an accepted
// connection whose grant no longer allows its ALPN. A dialed connection
// only has its grant replaced.
func (p *Policy) Watch(ctx context.Context) error {
	every := p.Recheck
	switch {
	case every < 0:
		return nil
	case every == 0:
		every = RecheckDefault
	}
	var changes <-chan struct{}
	if p.Changes != nil {
		ch, err := p.Changes(ctx)
		if err != nil {
			p.logf("irohtspolicy: no change events, re-checking every %v: %v", every, err)
		} else {
			changes = ch
		}
	}
	p.mu.Lock()
	if p.woken == nil {
		p.woken = make(chan struct{}, 1)
	}
	woken := p.woken
	p.mu.Unlock()
	floor := min(every, changeFloor)
	var (
		last time.Time        // when the last re-check started
		soon <-chan time.Time // a change's re-check, held back by floor
	)
	t := time.NewTimer(jitter(every))
	defer t.Stop()
	for {
		live := p.live()
		var tick <-chan time.Time
		if live {
			tick = t.C
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-woken:
			if !live {
				// The first connection after an idle spell waits a
				// whole interval, not what was left of an old one.
				t.Reset(jitter(every))
			}
			continue
		case <-tick:
		case <-soon:
		case _, ok := <-changes:
			if !ok {
				changes = nil
				continue
			}
			if wait := floor - time.Since(last); wait > 0 {
				if soon == nil {
					soon = time.After(wait)
				}
				continue
			}
		}
		soon = nil // this re-check serves any change held back
		last = time.Now()
		p.recheck(ctx)
		t.Reset(jitter(every))
	}
}

// changeFloor is the least time between re-checks that Changes brings
// forward, so peer churn cannot drive WhoIs faster than one per device
// per changeFloor (or per Recheck, if that is shorter).
var changeFloor = 5 * time.Second

// jitter returns d plus or minus up to a tenth of it.
func jitter(d time.Duration) time.Duration {
	if d < 10 {
		return d
	}
	return d - d/10 + rand.N(d/5)
}

func (p *Policy) live() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.conns) > 0
}

// recheck judges every live connection again, with one WhoIs per peer
// device however many connections it has.
func (p *Policy) recheck(ctx context.Context) {
	p.mu.Lock()
	byDevice := make(map[string][]*connState)
	for _, st := range p.conns {
		k := deviceKey(st.addr)
		byDevice[k] = append(byDevice[k], st)
	}
	p.mu.Unlock()
	for _, states := range byDevice {
		if ctx.Err() != nil {
			return
		}
		v := p.lookup(ctx, states[0].addr)
		for _, st := range states {
			if reason := p.recheckOne(st, v); reason != "" {
				p.logf("irohtspolicy: close %s %s from %s: %s", st.side, st.alpn, st.addr, reason)
				st.conn.CloseWithError(irohtailnet.RejectCode, reason)
			}
		}
	}
}

// deviceKey returns the IP of addr, an ip:port or an IP: WhoIs answers
// the same for every port of a device.
func deviceKey(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return addr
}

// A verdict is the result of one lookup, shared by every connection with
// the device.
type verdict struct {
	id       irohtailnet.Identity
	grant    Grant
	err      error
	stopping bool // the lookup failed because Watch is stopping
}

func (p *Policy) lookup(ctx context.Context, addr string) verdict {
	id, g, err := p.judge(ctx, addr)
	return verdict{id: id, grant: g, err: err, stopping: err != nil && ctx.Err() != nil}
}

// recheckOne applies v, the device's new verdict, to st and returns why
// st must close, or "".
func (p *Policy) recheckOne(st *connState, v verdict) string {
	if v.stopping {
		return "" // Watch is stopping; the lookup did not fail
	}
	if st.bound {
		if p.Binder == nil {
			return "mode B is off"
		}
		if _, err := p.Binder.lookup(st.remote); err != nil {
			return err.Error()
		}
	}
	if v.err != nil {
		return v.err.Error()
	}
	st.mu.Lock()
	was := st.id
	st.mu.Unlock()
	if v.id.StableID != was.StableID {
		return "address now belongs to another device"
	}
	if st.side == iroh.SideServer && !v.grant.Allows(Request{ALPN: st.alpn}) {
		return describe(v.id) + " no longer holds a grant for " + st.alpn
	}
	st.set(v.id, v.grant)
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
