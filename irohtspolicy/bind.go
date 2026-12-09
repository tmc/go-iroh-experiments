package irohtspolicy

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

// BindPath is where [Policy.BindHandler] answers.
const BindPath = "/irohtspolicy/v1/bind"

// MaxBindTTL is the longest a binding may last. A stolen endpoint key can
// be used, from the device it is bound to, for up to this long.
const MaxBindTTL = 10 * time.Minute

// signPrefix separates bind signatures from every other use of an iroh
// endpoint key.
const signPrefix = "irohtspolicy/v1/bind statement\n"

// A Binder enables mode B on a [Policy]: iroh connections over the open
// internet, judged by the tailnet. Set it as Policy.Binder, serve
// [Policy.BindHandler] on the device's tailnet address, and call
// [Policy.Bind] before dialing a peer.
//
// A connection with no tailnet path is admitted only for an endpoint that
// bound itself over the tailnet, with a statement signed by its endpoint
// key, to the device WhoIs names on that tailnet connection. The binding
// lasts at most TTL. Until it expires, whoever holds the endpoint's key
// is treated as that device; that is mode B's weakening over mode A,
// where WireGuard ties every packet to the device.
type Binder struct {
	// Key is this endpoint's secret key: [iroh.Endpoint.SecretKey].
	Key key.SecretKey
	// Device is this device's stable node ID, as Status reports it.
	Device string
	// Addr returns where this endpoint can be dialed:
	// [iroh.Endpoint.Addr]. Binding peers learn it in the reply.
	Addr func() netaddr.EndpointAddr
	// TTL is how long a binding lasts; zero or more than MaxBindTTL means
	// MaxBindTTL.
	TTL time.Duration

	now func() time.Time // for tests; nil means time.Now

	mu       sync.Mutex
	byID     map[key.EndpointID]binding
	byDevice map[string]key.EndpointID // untagged devices only
}

// A binding ties an endpoint ID to a tailnet device until expires.
type binding struct {
	device  string     // stable node ID
	ip      netip.Addr // the device's tailnet address, asked on re-check
	tagged  bool
	expires time.Time
}

// A Statement says that the holder of Endpoint's key consents to being
// judged, by Audience, as the tailnet device Device until Expires.
type Statement struct {
	Endpoint string    `json:"endpoint"`
	Device   string    `json:"device"`
	Audience string    `json:"audience"`
	Expires  time.Time `json:"expires"`
}

// signed is a statement on the wire: the exact bytes signed, and the
// signature over signPrefix followed by them.
type signed struct {
	Statement []byte `json:"statement"`
	Sig       []byte `json:"sig"`
}

// bindReply is the verifier's answer: its own statement, and where its
// endpoint can be dialed.
type bindReply struct {
	Signed signed   `json:"signed"`
	Addrs  []string `json:"addrs"`
}

func (b *Binder) clock() time.Time {
	if b.now != nil {
		return b.now()
	}
	return time.Now()
}

func (b *Binder) ttl() time.Duration {
	if b.TTL <= 0 || b.TTL > MaxBindTTL {
		return MaxBindTTL
	}
	return b.TTL
}

func (b *Binder) self() key.EndpointID { return b.Key.Public().EndpointID() }

// sign returns s signed with b's key.
func (b *Binder) sign(s Statement) (signed, error) {
	data, err := json.Marshal(s)
	if err != nil {
		return signed{}, err
	}
	sig := b.Key.Sign(append([]byte(signPrefix), data...))
	return signed{Statement: data, Sig: sig.Ed25519()}, nil
}

// open verifies sg and returns its statement, which must name audience,
// expire after now and at most ttl after it, and be signed by the key of
// the endpoint it names.
func open(sg signed, audience key.EndpointID, now time.Time, ttl time.Duration) (Statement, key.EndpointID, error) {
	var s Statement
	if err := json.Unmarshal(sg.Statement, &s, json.RejectUnknownMembers(true)); err != nil {
		return Statement{}, key.EndpointID{}, fmt.Errorf("statement: %w", err)
	}
	id, err := key.ParseEndpointID(s.Endpoint)
	if err != nil {
		return Statement{}, key.EndpointID{}, fmt.Errorf("statement endpoint: %w", err)
	}
	sig, err := key.SignatureFromSlice(sg.Sig)
	if err != nil {
		return Statement{}, key.EndpointID{}, errors.New("bad signature length")
	}
	if err := id.PublicKey().Verify(append([]byte(signPrefix), sg.Statement...), sig); err != nil {
		return Statement{}, key.EndpointID{}, errors.New("bad signature")
	}
	if s.Audience != audience.String() {
		return Statement{}, key.EndpointID{}, errors.New("statement is for another audience")
	}
	if !now.Before(s.Expires) {
		return Statement{}, key.EndpointID{}, errors.New("statement expired")
	}
	if s.Expires.Sub(now) > ttl {
		return Statement{}, key.EndpointID{}, fmt.Errorf("statement expires more than %v ahead", ttl)
	}
	if s.Device == "" {
		return Statement{}, key.EndpointID{}, errors.New("statement names no device")
	}
	return s, id, nil
}

// record binds id to device at ip until expires. An endpoint already
// bound to another device, and an untagged device already bound to
// another endpoint, are refused until that binding expires.
func (b *Binder) record(id key.EndpointID, bd binding) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked()
	if old, ok := b.byID[id]; ok && old.device != bd.device {
		return errors.New("endpoint is bound to another device")
	}
	if !bd.tagged {
		if other, ok := b.byDevice[bd.device]; ok && other != id {
			return errors.New("device is bound to another endpoint")
		}
	}
	if b.byID == nil {
		b.byID = make(map[key.EndpointID]binding)
		b.byDevice = make(map[string]key.EndpointID)
	}
	b.byID[id] = bd
	if !bd.tagged {
		b.byDevice[bd.device] = id
	}
	return nil
}

func (b *Binder) expireLocked() {
	now := b.clock()
	for id, bd := range b.byID {
		if !now.Before(bd.expires) {
			delete(b.byID, id)
			if b.byDevice[bd.device] == id {
				delete(b.byDevice, bd.device)
			}
		}
	}
}

// lookup returns the live binding of id.
func (b *Binder) lookup(id key.EndpointID) (binding, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	bd, ok := b.byID[id]
	if !ok {
		return binding{}, errors.New("no binding for endpoint")
	}
	if !b.clock().Before(bd.expires) {
		return binding{}, errors.New("binding expired")
	}
	return bd, nil
}

// BindHandler serves [BindPath] for mode B. A peer POSTs a statement
// binding its endpoint to its device, signed with its endpoint key; the
// device is taken from WhoIs on the request's own connection, never from
// anything the peer claims. The handler answers with this endpoint's own
// statement and address, so the binding is mutual. It answers 403 to a
// peer with no grant toward this node, a statement whose device is not
// the caller's, one for another audience, an expired or too-long one,
// and a bad signature, and 409 to a conflicting binding.
func (p *Policy) BindHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != BindPath {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		reply, status, err := p.bind(r.Context(), r.RemoteAddr, io.LimitReader(r.Body, 8192))
		if err != nil {
			p.logf("irohtspolicy: bind from %s refused: %v", r.RemoteAddr, err)
			http.Error(w, err.Error(), status)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.MarshalWrite(w, reply)
	})
}

// bind handles one bind request from remoteAddr.
func (p *Policy) bind(ctx context.Context, remoteAddr string, body io.Reader) (bindReply, int, error) {
	b := p.Binder
	if b == nil {
		return bindReply{}, http.StatusNotFound, errors.New("mode B is off")
	}
	var sg signed
	if err := json.UnmarshalRead(body, &sg, json.RejectUnknownMembers(true)); err != nil {
		return bindReply{}, http.StatusBadRequest, fmt.Errorf("request: %w", err)
	}
	now := b.clock()
	s, id, err := open(sg, b.self(), now, b.ttl())
	if err != nil {
		return bindReply{}, http.StatusForbidden, err
	}
	ap, err := netip.ParseAddrPort(remoteAddr)
	if err != nil {
		return bindReply{}, http.StatusBadRequest, fmt.Errorf("remote address: %w", err)
	}
	acc, err := p.judge(ctx, Peer{Endpoint: id, Side: iroh.SideServer, Addr: ap})
	if err != nil {
		return bindReply{}, http.StatusForbidden, err
	}
	who := acc.id
	if !acc.holdsAny() {
		return bindReply{}, http.StatusForbidden, errors.New(acc.reason(Request{}))
	}
	if who.StableID != s.Device {
		return bindReply{}, http.StatusForbidden, fmt.Errorf("statement names device %q, the caller is %q", s.Device, who.StableID)
	}
	bd := binding{device: s.Device, ip: ap.Addr().Unmap(), tagged: len(who.Tags) > 0, expires: s.Expires}
	if err := b.record(id, bd); err != nil {
		return bindReply{}, http.StatusConflict, err
	}
	p.logf("irohtspolicy: bound %s to %s (%s) until %v", id, describe(who), s.Device, s.Expires)
	mine, err := b.sign(Statement{Endpoint: b.self().String(), Device: b.Device, Audience: id.String(), Expires: s.Expires})
	if err != nil {
		return bindReply{}, http.StatusInternalServerError, err
	}
	reply := bindReply{Signed: mine}
	if b.Addr != nil {
		for _, a := range b.Addr().Addrs() {
			switch a.(type) {
			case netaddr.IPAddr, netaddr.RelayAddr:
				reply.Addrs = append(reply.Addrs, a.String())
			}
		}
	}
	return reply, 0, nil
}

// Bind binds this endpoint to this device at the verifier whose bind
// endpoint is at verifier, a tailnet ip:port, and whose endpoint ID is
// audience. It returns where the verifier's endpoint can be dialed.
//
// Bind checks the verifier's reply as the verifier checks the request:
// the statement must be signed by audience, name this endpoint, and name
// the device WhoIs reports at verifier's address, and that device must
// pass this Policy. It then records the verifier's binding, so a
// connection to it with no tailnet path is admitted until it expires.
// Call it again before then to keep the binding.
func (p *Policy) Bind(ctx context.Context, client *http.Client, verifier netip.AddrPort, audience key.EndpointID) (netaddr.EndpointAddr, error) {
	b := p.Binder
	if b == nil {
		return netaddr.EndpointAddr{}, errors.New("irohtspolicy: bind: mode B is off")
	}
	now := b.clock()
	sg, err := b.sign(Statement{Endpoint: b.self().String(), Device: b.Device, Audience: audience.String(), Expires: now.Add(b.ttl())})
	if err != nil {
		return netaddr.EndpointAddr{}, err
	}
	body, err := json.Marshal(sg)
	if err != nil {
		return netaddr.EndpointAddr{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://"+verifier.String()+BindPath, bytes.NewReader(body))
	if err != nil {
		return netaddr.EndpointAddr{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind: %s: %s", resp.Status, bytes.TrimSpace(msg))
	}
	var reply bindReply
	if err := json.UnmarshalRead(io.LimitReader(resp.Body, 8192), &reply, json.RejectUnknownMembers(true)); err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind reply: %w", err)
	}
	s, id, err := open(reply.Signed, b.self(), b.clock(), b.ttl())
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind reply: %w", err)
	}
	if id != audience {
		return netaddr.EndpointAddr{}, errors.New("irohtspolicy: bind reply: signed by another endpoint")
	}
	acc, err := p.judge(ctx, Peer{Endpoint: id, Side: iroh.SideClient, Addr: verifier})
	if err == nil && !acc.known(Request{}) {
		err = errors.New(acc.reason(Request{}))
	}
	if err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind: verifier: %w", err)
	}
	who := acc.id
	if who.StableID != s.Device {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind reply names device %q, the verifier is %q", s.Device, who.StableID)
	}
	if err := b.record(id, binding{device: s.Device, ip: verifier.Addr().Unmap(), tagged: len(who.Tags) > 0, expires: s.Expires}); err != nil {
		return netaddr.EndpointAddr{}, fmt.Errorf("irohtspolicy: bind: %w", err)
	}
	addr := netaddr.NewEndpointAddr(id)
	for _, a := range reply.Addrs {
		ta, err := netaddr.ParseTransportAddr(a)
		if err != nil {
			continue
		}
		switch ta.(type) {
		case netaddr.IPAddr, netaddr.RelayAddr:
			addr = addr.WithAddrs(ta)
		}
	}
	return addr, nil
}
