package irohtspolicy

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tmc/go-iroh-experiments/irohtailnet"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// This file checks the combination rule of policy-surface-design.md §2.5
// against the executable model in model/authz: the same small domain,
// the same invariants I1-I8b, and the model's counterexamples, run
// through the real Tailnet and Local authorities and the real combiner.

// The model's peers: a user, a second user, a tagged service, a user
// shared in from another tailnet, and a key with no tailnet at all.
var modelPeers = []struct {
	name   string
	login  string
	tag    string
	shared bool
	addr   string // "" for no tailnet
}{
	{"alice", "alice@example.com", "", false, "100.64.1.1:7400"},
	{"bob", "bob@example.com", "", false, "100.64.1.2:7400"},
	{"svc", "", "tag:svc", false, "100.64.1.3:7400"},
	{"dana", "dana@partner.example", "", true, "100.64.1.4:7400"},
	{"keyonly", "", "", false, ""},
}

// The model's two ALPNs, with op and topic folded in.
var modelALPNs = []string{"g", "irc"}

// grantCandidates are the (peer, alpn) grants tailnet corp may hold.
var grantCandidates = [][2]int{{0, 0}, {1, 0}, {3, 0}, {0, 1}, {2, 0}}

// A model is the domain's fixed parts: the peers' endpoint keys and
// scopes.
type model struct {
	keys              [5]key.EndpointID
	scopeG, scopeI    Scope
	scopeGI           Scope
	allowCandidates   []string
	tailnetCache      sync.Map // tailnetKey -> judged
	errDown, errWhoIs error
}

func newModel(t *testing.T) *model {
	m := &model{errDown: errors.New("down")}
	for i := range m.keys {
		m.keys[i] = newKey(t).Public().EndpointID()
	}
	var err error
	if m.scopeG, err = ParseScope(`{"alpns":["g"]}`); err != nil {
		t.Fatal(err)
	}
	m.scopeI, _ = ParseScope(`{"alpns":["irc"]}`)
	m.scopeGI, _ = ParseScope(`{"alpns":["g"]}`, `{"alpns":["irc"]}`)
	m.allowCandidates = []string{"corp:alice@example.com", "corp:tag:svc", "corp:dana@partner.example", "endpoint:" + m.keys[4].String()}
	return m
}

// scope returns the model's ceiling bitmask as a Scope: 1 g, 2 irc, 3 both.
func (m *model) scope(mask int) Scope {
	return [...]Scope{{}, m.scopeG, m.scopeI, m.scopeGI}[mask]
}

// whoIs is tailnet corp holding the grants in mask, or down.
type modelWhoIs struct {
	mask int
	up   bool
}

func (w modelWhoIs) WhoIs(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
	if !w.up {
		return nil, errors.New("tailscaled unreachable")
	}
	for i, p := range modelPeers {
		if p.addr == "" || p.addr != addr {
			continue
		}
		var vs []tailcfg.RawMessage
		for b, g := range grantCandidates {
			if w.mask&(1<<b) != 0 && g[0] == i {
				vs = append(vs, tailcfg.RawMessage(`{"alpns":["`+modelALPNs[g[1]]+`"]}`))
			}
		}
		var cm tailcfg.PeerCapMap
		if len(vs) > 0 {
			cm = tailcfg.PeerCapMap{testCap: vs}
		}
		switch {
		case p.tag != "":
			return tagged(cm, p.tag), nil
		case p.shared:
			return shared(p.login, cm), nil
		}
		return user(p.login, cm), nil
	}
	return nil, errors.New("no such peer")
}

// peer returns model peer i as an iroh connection's Peer: on corp's
// tailnet (carrier 0) or with no tailnet path (carrier 1).
func (m *model) peer(i, carrier int, side iroh.Side) Peer {
	p := Peer{Endpoint: m.keys[i], Side: side}
	if a := modelPeers[i].addr; a != "" && carrier == 0 {
		p.Addr = netip.MustParseAddrPort(a)
	}
	return p
}

type tailnetKey struct {
	mask, peer, carrier int
	up, danaShared      bool
}

// corpVerdict is tailnet corp's real verdict about a model peer, cached:
// it depends only on the grants, whether corp is up, the peer, its
// carrier, and whether dana's login is on SharedIn.
func (m *model) corpVerdict(t testing.TB, k tailnetKey) judged {
	if j, ok := m.tailnetCache.Load(k); ok {
		return j.(judged)
	}
	tn := &Tailnet{Label: "corp", WhoIs: modelWhoIs{k.mask, k.up}, Cap: testCap}
	if k.danaShared {
		tn.SharedIn = irohtailnet.Allowlist{"dana@partner.example"}
	}
	v, err := tn.Judge(context.Background(), m.peer(k.peer, k.carrier, iroh.SideServer))
	j := judged{v: v, err: err}
	m.tailnetCache.Store(k, j)
	return j
}

// modelLog is the membership log of the model: a local replica, so it
// answers a compromised key with Deny even while it cannot sync.
type modelLog struct {
	name                          string
	keys                          *[5]key.EndpointID
	members, revoked, compromised map[int]bool
	up                            bool
}

func (l *modelLog) Name() string { return l.name }

func (l *modelLog) Judge(_ context.Context, p Peer) (Verdict, error) {
	k := slices.Index(l.keys[:], p.Endpoint)
	if k >= 0 && l.compromised[k] {
		return Verdict{Status: Deny, Reason: "revoked as compromised"}, nil
	}
	if !l.up {
		return Verdict{}, errors.New(l.name + " cannot sync")
	}
	if k >= 0 && l.members[k] && !l.revoked[k] {
		return Verdict{Status: Allow, Principal: "member", Grant: Unlimited()}, nil
	}
	return Verdict{Status: Abstain}, nil
}

// memberStates enumerates key 0 as none, member, revoked or compromised,
// and key 4 as none or compromised, as the model does.
func memberStates() [][3]map[int]bool {
	var out [][3]map[int]bool
	for s0 := range 4 {
		for _, s4 := range []int{0, 3} {
			m, rv, cp := map[int]bool{}, map[int]bool{}, map[int]bool{}
			for k, s := range map[int]int{0: s0, 4: s4} {
				if s >= 1 {
					m[k] = true
				}
				if s == 2 {
					rv[k] = true
				}
				if s == 3 {
					cp[k] = true
				}
			}
			out = append(out, [3]map[int]bool{m, rv, cp})
		}
	}
	return out
}

func subsets[T any](xs []T) [][]T {
	var out [][]T
	for mask := range 1 << len(xs) {
		var s []T
		for i, x := range xs {
			if mask&(1<<i) != 0 {
				s = append(s, x)
			}
		}
		out = append(out, s)
	}
	return out
}

// A modelConfig is one trust configuration of the model's domain.
type modelConfig struct {
	mask, tc, lmode, lc int
	up                  bool
	allow               []string
	deny                bool // key 0 on the deny list
	ms                  [3]map[int]bool
}

func (mc modelConfig) String() string {
	return fmt.Sprintf("grants=%05b corp(up=%v ceil=%b) me(mode=%v scope=%b allow=%v) deny0=%v log(members=%v revoked=%v compromised=%v)",
		mc.mask, mc.up, mc.tc, Mode(mc.lmode), mc.lc, mc.allow, mc.deny, mc.ms[0], mc.ms[1], mc.ms[2])
}

// build returns the trusted authorities and the Policy config for mc.
func (m *model) build(t testing.TB, mc modelConfig) (*config, *modelLog) {
	log := &modelLog{name: "term", keys: &m.keys, members: mc.ms[0], revoked: mc.ms[1], compromised: mc.ms[2], up: true}
	p := &Policy{Authorities: []Trusted{
		{Authority: &Tailnet{Label: "corp", WhoIs: modelWhoIs{mc.mask, mc.up}, Cap: testCap}, Mode: ModeGrant, Scope: m.scope(mc.tc)},
		{Authority: &Local{Label: "me", Allow: mc.allow}, Mode: Mode(mc.lmode), Scope: m.scope(mc.lc)},
		{Authority: log, Mode: ModeGrant, Scope: m.scopeGI},
	}}
	if mc.deny {
		p.Deny = []string{"endpoint:" + m.keys[0].String()}
	}
	c, err := p.config()
	if err != nil {
		t.Fatalf("%v: %v", mc, err)
	}
	return c, log
}

// verdicts returns the phase-one verdicts for mc's authorities about a
// peer: corp's from the cache, the local list's left for resolve, and
// log's.
func (m *model) verdicts(t testing.TB, mc modelConfig, log *modelLog, peer, carrier int) []judged {
	danaShared := slices.Contains(mc.allow, "corp:dana@partner.example")
	corp := m.corpVerdict(t, tailnetKey{mc.mask, peer, carrier, mc.up, danaShared})
	v, err := log.Judge(context.Background(), m.peer(peer, carrier, iroh.SideServer))
	return []judged{corp, {}, {v: v, err: err}}
}

// decide is the combiner's decision on request r from peer, given
// phase-one verdicts js: allows for an accepted connection, known for a
// dialed one.
func decide(c *config, js []judged, peer Peer, r Request) bool {
	acc := c.resolve(peer, slices.Clone(js), time.Time{})
	if peer.Side == iroh.SideClient {
		return acc.known(r)
	}
	return acc.allows(r)
}

// with returns c with t appended.
func with(c *config, t Trusted, local []principal) *config {
	d := *c
	d.trusted = append(slices.Clip(c.trusted), t)
	d.locals = append(slices.Clip(c.locals), local)
	return &d
}

// The invariants of model/authz/invariants.go.
const (
	invI1  = "I1 local deny wins"
	invI2  = "I2 no grant beyond ceiling"
	invI3  = "I3 outage confined to scope"
	invI3n = "I3 outage reaches lists naming its principals"
	invI4  = "I4 grant authorities monotone"
	invI5  = "I5 require authorities antitone"
	invI6  = "I6 no lockout when requires reachable"
	invI8a = "I8a compromised revoke is global"
	invI8b = "I8b ordinary revoke is local"
)

// A tally counts, per invariant, how often its premise held and the
// first few violations.
type tally struct {
	mu    sync.Mutex
	fired map[string]int
	fails map[string][]string
	nfail map[string]int
}

func (y *tally) add(fired map[string]int, fails map[string][]string, nfail map[string]int) {
	y.mu.Lock()
	defer y.mu.Unlock()
	for k, n := range fired {
		y.fired[k] += n
	}
	for k, n := range nfail {
		y.nfail[k] += n
	}
	for k, fs := range fails {
		for _, f := range fs {
			if len(y.fails[k]) < 3 {
				y.fails[k] = append(y.fails[k], f)
			}
		}
	}
}

// TestCombineInvariants enumerates the model's trust configurations and
// requests and checks I1-I6 and I8 on the real combiner. I7 is
// TestFlagDefaultMatchesLegacy. With -short it checks one grant set in
// eight.
func TestCombineInvariants(t *testing.T) {
	m := newModel(t)
	y := &tally{fired: map[string]int{}, fails: map[string][]string{}, nfail: map[string]int{}}
	var configs, requests int
	var mu sync.Mutex
	t.Run("grants", func(t *testing.T) {
		for mask := range 1 << len(grantCandidates) {
			if testing.Short() && mask%8 != 3 {
				continue
			}
			t.Run(fmt.Sprintf("%05b", mask), func(t *testing.T) {
				t.Parallel()
				nc, nr := m.checkGrantSet(t, mask, y)
				mu.Lock()
				configs += nc
				requests += nr
				mu.Unlock()
			})
		}
	})
	t.Logf("%d trust configurations x %d requests = %d decisions", configs, requests/max(configs, 1), requests)
	for _, inv := range []string{invI1, invI2, invI3, invI3n, invI4, invI5, invI6, invI8a, invI8b} {
		t.Logf("%-40s premise held %d times", inv, y.fired[inv])
		if y.fired[inv] == 0 {
			t.Errorf("%s: premise never held; the check is vacuous", inv)
		}
		if n := y.nfail[inv]; n > 0 {
			t.Errorf("%s: %d violations; the first few follow", inv, n)
		}
		for _, f := range y.fails[inv] {
			t.Errorf("FAIL %s\n\t%s", inv, f)
		}
	}
}

func (m *model) checkGrantSet(t *testing.T, mask int, y *tally) (configs, requests int) {
	fired := map[string]int{}
	fails := map[string][]string{}
	nfail := map[string]int{}
	fail := func(inv string, format string, args ...any) {
		nfail[inv]++
		if len(fails[inv]) < 3 {
			fails[inv] = append(fails[inv], fmt.Sprintf(format, args...))
		}
	}
	allowAll := []string{}
	for _, k := range m.keys {
		allowAll = append(allowAll, "endpoint:"+k.String())
	}
	for _, up := range []bool{true, false} {
		for _, tc := range []int{1, 3} {
			for _, lmode := range []int{int(ModeGrant), int(ModeRequire)} {
				for _, lc := range []int{1, 3} {
					for _, allow := range subsets(m.allowCandidates) {
						for _, deny := range []bool{false, true} {
							for _, ms := range memberStates() {
								mc := modelConfig{mask, tc, lmode, lc, up, allow, deny, ms}
								c, log := m.build(t, mc)
								configs++
								for pi := range modelPeers {
									for carrier := range 2 {
										js := m.verdicts(t, mc, log, pi, carrier)
										for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
											peer := m.peer(pi, carrier, side)
											for ai, alpn := range modelALPNs {
												requests++
												r := Request{ALPN: alpn}
												m.checkOne(mc, c, log, js, peer, pi, ai, r, allowAll, fired, fail)
											}
										}
									}
								}
							}
						}
					}
				}
			}
		}
	}
	y.add(fired, fails, nfail)
	return configs, requests
}

// checkOne checks every invariant for one request. Like the model, it
// checks I2, I3 and I6 on accepted connections only: the model does not
// judge dialed ones, and the code keeps a dialed connection whenever a
// grant authority knows the peer, whatever its ceiling. I1, I4, I5 and
// I8a hold for both.
func (m *model) checkOne(mc modelConfig, c *config, log *modelLog, js []judged, peer Peer, pi, ai int, r Request, allowAll []string, fired map[string]int, fail func(string, string, ...any)) {
	got := decide(c, js, peer, r)
	remote := peer.Side == iroh.SideServer
	desc := func() string {
		return fmt.Sprintf("%v; req{peer=%s side=%v addr=%v alpn=%s} -> %v", mc, modelPeers[pi].name, peer.Side, peer.Addr.IsValid(), r.ALPN, got)
	}
	// I1
	if mc.deny && pi == 0 {
		fired[invI1]++
		if got {
			fail(invI1, "%s: allowed although its key is on deny", desc())
		}
	}
	if remote {
		for i, tr := range c.trusted {
			in := tr.Scope.Contains(r)
			// I2: a grant authority widened to allow everything changes
			// nothing outside its ceiling.
			if tr.Mode == ModeGrant && !in {
				d, wjs := c, slices.Clone(js)
				switch i {
				case 0:
					if wjs[0].err == nil {
						wjs[0].v.Status, wjs[0].v.Grant = Allow, Unlimited()
					}
				case 1:
					d = &config{trusted: slices.Clone(c.trusted), locals: slices.Clone(c.locals), deny: c.deny}
					l := &Local{Label: "me", Allow: append(slices.Clone(mc.allow), allowAll...)}
					d.trusted[1].Authority = l
					d.locals[1], _ = l.principals()
				case 2:
					wjs[2] = judged{v: Verdict{Status: Allow, Grant: Unlimited()}}
				}
				fired[invI2]++
				if decide(d, wjs, peer, r) != got {
					fail(invI2, "%s: widening %s outside its ceiling changed the verdict", desc(), tr.Authority.Name())
				}
			}
			// I3: an outage changes nothing outside the authority's
			// scope, and never adds access. A local list is always
			// answerable, so it has no outage.
			if i == 1 {
				continue
			}
			djs := slices.Clone(js)
			switch i {
			case 0:
				djs[0] = judged{err: m.errDown}
			case 2:
				down := *log
				down.up = false
				v, err := down.Judge(context.Background(), peer)
				djs[2] = judged{v: v, err: err}
			}
			gotDown := decide(c, djs, peer, r)
			// Unlike the model, which reads a peer's login and tags as
			// ground truth, the code learns them from the authority that
			// names them: while it is down, a local list's entries
			// qualified with it cannot match. Its outage then also
			// reaches the requests such a list covers.
			named := c.trusted[1].Scope.Contains(r) && slices.ContainsFunc(mc.allow, func(e string) bool {
				return strings.HasPrefix(e, tr.Authority.Name()+":")
			})
			inv := invI3
			if !in && named {
				inv = invI3n
			}
			fired[inv]++
			if !in && !named && gotDown != got {
				fail(invI3, "%s: outage of %s changed a verdict outside its scope (%v -> %v)", desc(), tr.Authority.Name(), got, gotDown)
			}
			if gotDown && !got {
				fail(inv, "%s: outage of %s added access", desc(), tr.Authority.Name())
			}
		}
	}
	// I4 and I5: adding a grant authority never removes access, and
	// adding a require authority never adds it.
	k := slices.Index(m.keys[:], peer.Endpoint)
	for _, ceil := range []int{1, 2, 3} {
		extra := &modelLog{name: "extra", keys: &m.keys, members: map[int]bool{(k + 1) % 5: true}, up: true}
		v, err := extra.Judge(context.Background(), peer)
		d := with(c, Trusted{Authority: extra, Mode: ModeGrant, Scope: m.scope(ceil)}, nil)
		if got {
			fired[invI4]++
			if !decide(d, append(slices.Clone(js), judged{v: v, err: err}), peer, r) {
				fail(invI4, "%s: adding grant authority with ceiling %b removed access", desc(), ceil)
			}
		}
		for _, allow := range [][]string{nil, {"endpoint:" + peer.Endpoint.String()}} {
			l := &Local{Label: "req", Allow: allow}
			prs, _ := l.principals()
			d := with(c, Trusted{Authority: l, Mode: ModeRequire, Scope: m.scope(ceil)}, prs)
			if !got {
				fired[invI5]++
				if decide(d, append(slices.Clone(js), judged{}), peer, r) {
					fail(invI5, "%s: adding require authority (scope %b, allow %v) added access", desc(), ceil, allow)
				}
			}
		}
	}
	if !remote {
		if mc.ms[2][k] {
			fired[invI8a]++
			if got {
				fail(invI8a, "%s: dialed connection kept although term revoked its key as compromised", desc())
			}
		}
		return
	}
	// I6: no deny applies, every require authority in scope is reachable
	// and allows, and a reachable grant authority allows within its
	// ceiling: the request is allowed.
	acc := c.resolve(peer, slices.Clone(js), time.Time{})
	if !(mc.deny && pi == 0) {
		reqOK, grantOK := true, false
		for _, j := range acc.judged {
			in := j.scope.Contains(r)
			switch {
			case j.mode == ModeRequire && in:
				if !j.grants(r, acc.at) {
					reqOK = false
				}
			case j.mode == ModeGrant && in && j.grants(r, acc.at):
				grantOK = true
			}
		}
		if reqOK && grantOK && !mc.ms[2][k] {
			fired[invI6]++
			if !got {
				fail(invI6, "%s: denied although every require in scope allows and a grant allows", desc())
			}
		}
	}
	// I8a and I8b.
	if mc.ms[2][k] {
		fired[invI8a]++
		if got {
			fail(invI8a, "%s: allowed although term revoked its key as compromised", desc())
		}
	}
	if mc.ms[1][k] {
		fired[invI8b]++
		gone := *log
		gone.members, gone.revoked = maps2(log.members, k), maps2(log.revoked, k)
		v, err := gone.Judge(context.Background(), peer)
		ojs := slices.Clone(js)
		ojs[2] = judged{v: v, err: err}
		if decide(c, ojs, peer, r) != got {
			fail(invI8b, "%s: an ordinary revoke in term changed more than term's own grant", desc())
		}
	}
}

// maps2 returns m without k.
func maps2(m map[int]bool, k int) map[int]bool {
	out := map[int]bool{}
	for x, v := range m {
		if x != k {
			out[x] = v
		}
	}
	return out
}

// legacyAdmit is a7af240's Policy.judge and admit, frozen: the oracle for
// I7. local is Policy.Local, which was a required list and the shared-in
// list at once.
func legacyAdmit(who irohtailnet.WhoIser, local irohtailnet.Allowlist, addr string, side iroh.Side, alpn string) bool {
	if addr == "" {
		return false // no tailnet path, no Binder
	}
	r, err := who.WhoIs(context.Background(), addr)
	if err != nil {
		return false
	}
	id, err := irohtailnet.IdentityOf(r)
	if err != nil {
		return false
	}
	if id.Shared && !local.Allows(id) {
		return false
	}
	if local != nil && !local.Allows(id) {
		return false
	}
	g, _ := Parse(r.CapMap, testCap)
	if side == iroh.SideServer && !g.Allows(Request{ALPN: alpn}) {
		return false
	}
	return true
}

// legacyCheck is a7af240's Check and CheckRequest: holds any value, or
// allows r.
func legacyCheck(who irohtailnet.WhoIser, local irohtailnet.Allowlist, addr string, r *Request) bool {
	resp, err := who.WhoIs(context.Background(), addr)
	if err != nil {
		return false
	}
	id, err := irohtailnet.IdentityOf(resp)
	if err != nil || id.Shared && !local.Allows(id) || local != nil && !local.Allows(id) {
		return false
	}
	g, _ := Parse(resp.CapMap, testCap)
	if r == nil {
		return !g.IsZero()
	}
	return g.Allows(*r)
}

// I7: -policy-cap with -allow and no trust file (SetAllowlist) decides
// every request exactly as a7af240's Policy with Local did: accepted,
// dialed, Check and CheckRequest, over the model's domain, through the
// whole Policy.
func TestFlagDefaultMatchesLegacy(t *testing.T) {
	m := newModel(t)
	lists := subsets([]string{"alice@example.com", "bob@example.com", "tag:svc", "dana@partner.example"})
	n := 0
	for mask := range 1 << len(grantCandidates) {
		for _, up := range []bool{true, false} {
			who := modelWhoIs{mask, up}
			for _, list := range append(lists, nil) {
				var l irohtailnet.Allowlist
				if list != nil {
					l = irohtailnet.Allowlist(list)
				}
				p := &Policy{WhoIs: who, Cap: testCap}
				if l != nil {
					p.SetAllowlist(l)
				}
				for pi, mp := range modelPeers {
					for carrier := range 2 {
						addr := mp.addr
						if carrier == 1 {
							addr = ""
						}
						for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
							for _, alpn := range modelALPNs {
								n++
								_, err := p.admit(context.Background(), m.peer(pi, carrier, side), alpn, nil)
								want := legacyAdmit(who, l, addr, side, alpn)
								if (err == nil) != want {
									t.Fatalf("grants=%05b up=%v -allow=%v peer=%s carrier=%d %v alpn=%s: got %v, a7af240 %v", mask, up, l, mp.name, carrier, side, alpn, err, want)
								}
							}
						}
						if addr == "" {
							continue
						}
						_, err := p.Check(context.Background(), addr)
						if want := legacyCheck(who, l, addr, nil); (err == nil) != want {
							t.Fatalf("Check grants=%05b up=%v -allow=%v peer=%s: got %v, a7af240 %v", mask, up, l, mp.name, err, want)
						}
						for _, alpn := range modelALPNs {
							r := Request{ALPN: alpn}
							_, err := p.CheckRequest(context.Background(), addr, r)
							if want := legacyCheck(who, l, addr, &r); (err == nil) != want {
								t.Fatalf("CheckRequest grants=%05b up=%v -allow=%v peer=%s alpn=%s: got %v, a7af240 %v", mask, up, l, mp.name, alpn, err, want)
							}
						}
					}
				}
			}
		}
	}
	t.Logf("%d decisions match a7af240", n)
}

// The model's counterexamples for the -allow options (results.txt),
// replayed on the code's default, require. Its two liveness failures
// remain, by design, and its safety properties hold.
func TestModelCounterexamples(t *testing.T) {
	m := newModel(t)
	ctx := context.Background()
	admitted := func(mask int, up bool, allow irohtailnet.Allowlist, peer int) bool {
		p := &Policy{WhoIs: modelWhoIs{mask, up}, Cap: testCap}
		p.SetAllowlist(allow)
		_, err := p.admit(ctx, m.peer(peer, 0, iroh.SideServer), "g", nil)
		return err == nil
	}
	// P1 fails: corp grants alice gossip, -allow corp:tag:svc: alice
	// is refused; the owner's list overrides the admin.
	if admitted(1, true, irohtailnet.Allowlist{"tag:svc"}, 0) {
		t.Error("P1 counterexample: alice admitted though -allow names only tag:svc")
	}
	// P4 fails: the tailnet is unreachable, -allow alice: refused.
	if admitted(1, false, irohtailnet.Allowlist{"alice@example.com"}, 0) {
		t.Error("P4 counterexample: alice admitted while the only grant authority is down")
	}
	// P2 holds: union's counterexample (no grant, alice listed) refuses.
	if admitted(0, true, irohtailnet.Allowlist{"alice@example.com"}, 0) {
		t.Error("P2: the list granted what the policy never did")
	}
	// P5 holds: dana, shared in and granted, needs her exact login.
	if admitted(1<<2, true, irohtailnet.Allowlist{"alice@example.com"}, 3) {
		t.Error("P5: shared-in dana admitted without her login on the list")
	}
	if !admitted(1<<2, true, irohtailnet.Allowlist{"dana@partner.example"}, 3) {
		t.Error("P5: shared-in dana refused with her login on the list")
	}
}

// A grant authority's outage removes only its own grants: another grant
// authority's grants go on.
func TestOutageConfined(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	down := &fakeAuthority{name: "down", down: true}
	up := &fakeAuthority{name: "up", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: grantOf(t, `{"alpns":["/iroh-gossip/1"]}`)}}}
	p := &Policy{Authorities: grantAll(down, up)}
	for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
		if _, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: side}, gossipALPN, nil); err != nil {
			t.Errorf("%v: refused while only the other grant authority is down: %v", side, err)
		}
	}
	if _, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer}, blobsALPN, nil); err == nil {
		t.Error("admitted for an ALPN no reachable authority grants")
	}
}

// A require authority gates only requests in its scope.
func TestRequireScoped(t *testing.T) {
	ep, other := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	g := grantOf(t, `{"alpns":["/iroh-gossip/1"]}`, `{"alpns":["irc"]}`)
	grants := &fakeAuthority{name: "grants", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: g}, other: {Status: Allow, Grant: g}}}
	irc, _ := ParseScope(`{"alpns":["irc"]}`)
	p := &Policy{Authorities: append(grantAll(grants),
		Trusted{Authority: &Local{Label: "me", Allow: []string{"endpoint:" + ep.String()}}, Mode: ModeRequire, Scope: irc})}
	tests := []struct {
		ep   key.EndpointID
		alpn string
		want bool
	}{
		{ep, "irc", true},
		{ep, gossipALPN, true},
		{other, "irc", false},
		{other, gossipALPN, true}, // outside the require's scope
	}
	for _, tt := range tests {
		for _, side := range []iroh.Side{iroh.SideServer, iroh.SideClient} {
			_, err := p.admit(context.Background(), Peer{Endpoint: tt.ep, Side: side}, tt.alpn, nil)
			if (err == nil) != tt.want {
				t.Errorf("listed=%v %v alpn=%s: %v, want allowed=%v", tt.ep == ep, side, tt.alpn, err, tt.want)
			}
		}
	}
}

// A grant authority's ceiling clips its verdict per request, by the rule
// of Grant.Allows: a ceiling value without topics admits no request with
// one.
func TestCeilingClips(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	wide := &fakeAuthority{name: "wide", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: Unlimited()}}}
	ceil, _ := ParseScope(`{"alpns":["/iroh-gossip/1"],"topics":["irc:#ops"]}`, `{"alpns":["irc"]}`)
	p := &Policy{Authorities: []Trusted{{Authority: wide, Mode: ModeGrant, Scope: ceil}}}
	acc, err := p.judge(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		r    Request
		want bool
	}{
		{Request{ALPN: "irc"}, true},
		{Request{ALPN: gossipALPN, Topic: "irc:#ops"}, true},
		{Request{ALPN: gossipALPN}, true},
		{Request{ALPN: gossipALPN, Topic: "irc:#dev"}, false},
		{Request{ALPN: "irc", Topic: "irc:#ops"}, false},
		{Request{ALPN: blobsALPN}, false},
	}
	for _, tt := range tests {
		if got := acc.allows(tt.r); got != tt.want {
			t.Errorf("allows(%+v) = %v, want %v", tt.r, got, tt.want)
		}
	}
	if !acc.holdsAny() {
		t.Error("holdsAny = false for an authority granting within its ceiling")
	}
	narrow, _ := ParseScope(`{"alpns":["x"]}`)
	q := &Policy{Authorities: []Trusted{{Authority: &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: grantOf(t, `{"alpns":["irc"]}`)}}}, Mode: ModeGrant, Scope: narrow}}}
	if _, err := q.Check(context.Background(), ""); err == nil {
		t.Error("Check of an unparsable address succeeded")
	}
	acc, _ = q.judge(context.Background(), Peer{Endpoint: ep})
	if acc.holdsAny() {
		t.Error("holdsAny = true for a grant clipped to nothing")
	}
}

// A deny entry naming a principal applies through every authority, and
// while its authority cannot say who the peer is, it refuses the peer:
// a partition never drops a deny entry.
func TestDenyFailsClosed(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	byKey := &fakeAuthority{name: "keys", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: Unlimited()}}}
	ctx := context.Background()
	for _, tt := range []struct {
		name string
		who  irohtailnet.WhoIser
		addr string
		want bool
	}{
		{"denied principal", testWhoIs(), alice, false},
		{"other principal", testWhoIs(), bob, true},
		{"tailnet down", ctxWhoIs{fakeWhoIs{}}, alice, false},
		{"no tailnet path", testWhoIs(), "", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := &Policy{Authorities: append([]Trusted{{Authority: &Tailnet{Label: "corp", WhoIs: tt.who, Cap: testCap}, Mode: ModeGrant, Scope: AllRequests}}, grantAll(byKey)...), Deny: []string{"corp:alice@example.com"}}
			if tt.name == "tailnet down" {
				p.Authorities[0].Authority.(*Tailnet).WhoIs = erringWhoIs{}
			}
			peer := Peer{Endpoint: ep, Side: iroh.SideServer}
			if tt.addr != "" {
				peer.Addr = netip.MustParseAddrPort(tt.addr)
			}
			_, err := p.admit(ctx, peer, gossipALPN, nil)
			if (err == nil) != tt.want {
				t.Fatalf("admit = %v, want allowed=%v", err, tt.want)
			}
		})
	}
}

type erringWhoIs struct{}

func (erringWhoIs) WhoIs(context.Context, string) (*apitype.WhoIsResponse, error) {
	return nil, errors.New("tailscaled unreachable")
}

// A verdict older than MaxStale, or past its Expires, is unavailable.
func TestStaleVerdict(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	now := time.Now()
	for _, tt := range []struct {
		name string
		v    Verdict
		max  time.Duration
		want bool
	}{
		{"fresh", Verdict{Status: Allow, Grant: Unlimited(), Fresh: now}, time.Minute, true},
		{"stale", Verdict{Status: Allow, Grant: Unlimited(), Fresh: now.Add(-time.Hour)}, time.Minute, false},
		{"no limit", Verdict{Status: Allow, Grant: Unlimited(), Fresh: now.Add(-time.Hour)}, 0, true},
		{"expired", Verdict{Status: Allow, Grant: Unlimited(), Expires: now.Add(-time.Second)}, 0, false},
	} {
		a := &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{ep: tt.v}}
		p := &Policy{Authorities: []Trusted{{Authority: a, Mode: ModeGrant, Scope: AllRequests, MaxStale: tt.max}}}
		_, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer}, gossipALPN, nil)
		if (err == nil) != tt.want {
			t.Errorf("%s: admit = %v, want allowed=%v", tt.name, err, tt.want)
		}
	}
}

// A misconfigured Policy refuses every peer.
func TestPolicyConfigRefused(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	a := &fakeAuthority{name: "a", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Grant: Unlimited()}}}
	for name, p := range map[string]*Policy{
		"duplicate name":       {Authorities: grantAll(a, a)},
		"no mode":              {Authorities: []Trusted{{Authority: a, Scope: AllRequests}}},
		"two tailnets":         {WhoIs: testWhoIs(), Cap: testCap, Authorities: []Trusted{{Authority: &Tailnet{Label: "corp", WhoIs: testWhoIs(), Cap: testCap}, Mode: ModeGrant, Scope: AllRequests}}},
		"require without cap":  {Require: irohtailnet.Allowlist{"a@example.com"}, Authorities: grantAll(a)},
		"local names stranger": {Authorities: append(grantAll(a), Trusted{Authority: &Local{Allow: []string{"corp:a@example.com"}}, Mode: ModeRequire, Scope: AllRequests})},
		"deny names stranger":  {Authorities: grantAll(a), Deny: []string{"corp:a@example.com"}},
		"invalid deny":         {Authorities: grantAll(a), Deny: []string{"endpoint:nope"}},
		"bad name":             {Authorities: grantAll(&fakeAuthority{name: "Bad"})},
	} {
		if _, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: iroh.SideClient}, gossipALPN, nil); err == nil || !strings.Contains(err.Error(), "misconfigured") {
			t.Errorf("%s: admit = %v, want a misconfiguration refusal", name, err)
		}
	}
}

// While a tailnet authority is down, a local list's entries qualified
// with it cannot match, since only it can say who the peer is; its
// endpoint entries still do.
func TestLocalNamesNeedTheirAuthority(t *testing.T) {
	ep, other := newKey(t).Public().EndpointID(), newKey(t).Public().EndpointID()
	p := &Policy{Authorities: []Trusted{
		{Authority: &Tailnet{Label: "corp", WhoIs: erringWhoIs{}, Cap: testCap}, Mode: ModeGrant, Scope: AllRequests},
		{Authority: &Local{Label: "me", Allow: []string{"corp:alice@example.com", "endpoint:" + ep.String()}}, Mode: ModeGrant, Scope: AllRequests},
	}}
	for _, tt := range []struct {
		ep   key.EndpointID
		want bool
	}{{ep, true}, {other, false}} {
		peer := Peer{Endpoint: tt.ep, Side: iroh.SideServer, Addr: netip.MustParseAddrPort(alice)}
		_, err := p.admit(context.Background(), peer, gossipALPN, nil)
		if (err == nil) != tt.want {
			t.Errorf("endpoint listed=%v: admit = %v, want allowed=%v", tt.ep == ep, err, tt.want)
		}
	}
}

// A local entry qualified with one authority matches only the names that
// authority gives: another authority calling the peer the same login
// does not make it that principal.
func TestQualifiedNames(t *testing.T) {
	ep := newKey(t).Public().EndpointID()
	liar := &fakeAuthority{name: "lab", verdicts: map[key.EndpointID]Verdict{ep: {Status: Allow, Names: []string{"alice@example.com"}, Grant: grantOf(t, `{"alpns":["x"]}`)}}}
	for _, tt := range []struct {
		entry string
		want  bool
	}{{"corp:alice@example.com", false}, {"lab:alice@example.com", true}} {
		p := &Policy{Authorities: []Trusted{
			{Authority: &Tailnet{Label: "corp", WhoIs: testWhoIs(), Cap: testCap}, Mode: ModeGrant, Scope: AllRequests},
			{Authority: liar, Mode: ModeGrant, Scope: AllRequests},
			{Authority: &Local{Label: "me", Allow: []string{tt.entry}}, Mode: ModeGrant, Scope: AllRequests},
		}}
		_, err := p.admit(context.Background(), Peer{Endpoint: ep, Side: iroh.SideServer}, gossipALPN, nil)
		if (err == nil) != tt.want {
			t.Errorf("allow %s: admit = %v, want allowed=%v", tt.entry, err, tt.want)
		}
	}
}
