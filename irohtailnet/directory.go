package irohtailnet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/tmc/go-iroh/dns"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
	"tailscale.com/ipn/ipnstate"
)

// DefaultIDPort is the tailnet TCP port an [IDHandler] is served on unless
// a deployment picks another.
const DefaultIDPort = 7401

const (
	fetchTimeout    = 3 * time.Second
	defaultMaxAge   = 30 * time.Second
	minRefreshDelay = 2 * time.Second
)

// A Directory finds the iroh endpoints on a tailnet: the tailnet is the
// rendezvous. It lists the tailnet's devices, keeps those its Allowlist
// allows, and asks each one's ID endpoint ([IDHandler]) which endpoint ID
// it runs. It is an [iroh.AddressResolver], so an endpoint given it with
// [iroh.WithAddressLookup] can dial a peer by endpoint ID alone.
//
// A device's answer is not trusted: dialing the ID it names checks it in
// the TLS handshake.
type Directory struct {
	// Status lists the tailnet's devices. (*local.Client).Status is one.
	Status func(context.Context) (*ipnstate.Status, error)
	// Client fetches from peers over the tailnet. (*tsnet.Server).HTTPClient
	// returns one.
	Client *http.Client
	// Allow chooses which devices are asked. A device it does not allow is
	// never listed.
	Allow Allowlist
	// Select, if set, chooses which devices are asked in place of Allow.
	// It suits a deployment where each device's ID endpoint decides whom
	// it answers, so the listing side need not know.
	Select func(Identity) bool
	// Port is the peers' ID port; zero means DefaultIDPort.
	Port uint16
	// MaxAge is how long a listing is used before Resolve refreshes it;
	// zero means 30 seconds.
	MaxAge time.Duration
	// Logf, if set, receives a line for each device that could not be asked.
	Logf func(format string, args ...any)

	mu        sync.Mutex
	byID      map[key.EndpointID]netip.AddrPort
	refreshed time.Time
}

var _ iroh.AddressResolver = (*Directory)(nil)

// Refresh lists the tailnet again and asks every allowed device for its
// endpoint ID. Devices that do not answer are left out.
func (d *Directory) Refresh(ctx context.Context) error {
	if d.Status == nil || d.Client == nil {
		return errors.New("directory: Status and Client are required")
	}
	st, err := d.Status(ctx)
	if err != nil {
		return fmt.Errorf("directory: status: %w", err)
	}
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		byID = make(map[key.EndpointID]netip.AddrPort)
	)
	for _, p := range st.Peer {
		id, ok := peerIdentity(st, p)
		if !ok || !d.selects(id) {
			continue
		}
		ip, ok := tailnetIPv4(p.TailscaleIPs)
		if !ok {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := d.fetch(ctx, ip)
			if err != nil {
				d.logf("irohtailnet: directory: ask %s (%s): %v", ip, id.describe(), err)
				return
			}
			eid, err := key.ParseEndpointID(info.ID)
			if err != nil || info.UDP == 0 {
				d.logf("irohtailnet: directory: %s (%s) answered %+v", ip, id.describe(), info)
				return
			}
			mu.Lock()
			byID[eid] = netip.AddrPortFrom(ip, info.UDP)
			mu.Unlock()
		}()
	}
	wg.Wait()
	d.mu.Lock()
	d.byID = byID
	d.refreshed = time.Now()
	d.mu.Unlock()
	return nil
}

// Peers returns the endpoints found by the last Refresh, each with its
// tailnet address.
func (d *Directory) Peers() []netaddr.EndpointAddr {
	d.mu.Lock()
	defer d.mu.Unlock()
	addrs := make([]netaddr.EndpointAddr, 0, len(d.byID))
	for id, ap := range d.byID {
		addrs = append(addrs, netaddr.NewEndpointAddr(id).WithAddrs(Encode(ap)))
	}
	return addrs
}

// Resolve implements [iroh.AddressResolver]. It answers from the last
// listing, refreshing it first if it is older than MaxAge or does not name
// id and was not refreshed in the last two seconds.
func (d *Directory) Resolve(ctx context.Context, id key.EndpointID) iter.Seq2[iroh.Item, error] {
	return func(yield func(iroh.Item, error) bool) {
		ap, ok, stale := d.lookup(id)
		if !ok || stale {
			if err := d.Refresh(ctx); err != nil {
				yield(iroh.Item{}, err)
				return
			}
			ap, ok, _ = d.lookup(id)
		}
		if !ok {
			return
		}
		info := dns.EndpointInfoFromAddr(netaddr.NewEndpointAddr(id).WithAddrs(Encode(ap)))
		yield(iroh.NewItem(info, "irohtailnet", nil), nil)
	}
}

// lookup returns id's address and whether the listing should be refreshed.
func (d *Directory) lookup(id key.EndpointID) (ap netip.AddrPort, ok, stale bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	maxAge := d.MaxAge
	if maxAge == 0 {
		maxAge = defaultMaxAge
	}
	age := time.Since(d.refreshed)
	ap, ok = d.byID[id]
	stale = d.refreshed.IsZero() || age > maxAge || (!ok && age > minRefreshDelay)
	return ap, ok, stale
}

func (d *Directory) fetch(ctx context.Context, ip netip.Addr) (IDInfo, error) {
	port := d.Port
	if port == 0 {
		port = DefaultIDPort
	}
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	u := "http://" + netip.AddrPortFrom(ip, port).String() + IDPath
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return IDInfo{}, err
	}
	resp, err := d.Client.Do(req)
	if err != nil {
		return IDInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return IDInfo{}, errors.New("status " + strconv.Itoa(resp.StatusCode))
	}
	var info IDInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&info); err != nil {
		return IDInfo{}, err
	}
	return info, nil
}

func (d *Directory) selects(id Identity) bool {
	if d.Select != nil {
		return d.Select(id)
	}
	return d.Allow.Allows(id)
}

func (d *Directory) logf(format string, args ...any) {
	if d.Logf != nil {
		d.Logf(format, args...)
	}
}

// peerIdentity is [IdentityOf] for a device in a status listing.
func peerIdentity(st *ipnstate.Status, p *ipnstate.PeerStatus) (Identity, bool) {
	id := Identity{
		Node:     p.DNSName,
		StableID: string(p.ID),
		Shared:   !p.AltSharerUserID.IsZero(),
	}
	if p.Tags != nil && p.Tags.Len() > 0 {
		id.Tags = p.Tags.AsSlice()
		return id, true
	}
	u, ok := st.User[p.UserID]
	if !ok || !ValidLogin(u.LoginName) {
		return Identity{}, false
	}
	id.Login = u.LoginName
	return id, true
}

func tailnetIPv4(ips []netip.Addr) (netip.Addr, bool) {
	for _, ip := range ips {
		if ip.Is4() && IsTailnetAddr(ip) {
			return ip, true
		}
	}
	return netip.Addr{}, false
}
