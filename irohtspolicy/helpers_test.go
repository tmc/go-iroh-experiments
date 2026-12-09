package irohtspolicy

import (
	"context"
	"net/netip"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
)

// set gives s the verdict of one tailnet authority that knows the peer as
// id and grants it g.
func (s *connState) set(id irohtailnet.Identity, g Grant) {
	s.update(&access{
		at:     time.Now(),
		id:     id,
		judged: []judged{{name: "tailnet", mode: ModeGrant, scope: AllRequests, v: Verdict{Status: Allow, Principal: describe(id), Names: names(id), Identity: id, Grant: g}}},
	})
}

// admitAt is admit for a peer at addr with endpoint ID remote.
func (p *Policy) admitAt(ctx context.Context, addr string, remote key.EndpointID, side iroh.Side, alpn string) error {
	_, err := p.admit(ctx, Peer{Endpoint: remote, Side: side, Addr: netip.MustParseAddrPort(addr)}, alpn, nil)
	return err
}
