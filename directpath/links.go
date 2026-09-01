package directpath

import (
	"context"
	"fmt"
	"net"
	"os/exec"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"
)

// LinkKind identifies a direct network technology.
type LinkKind string

const (
	// AWDL is Apple's peer-to-peer Wi-Fi link.
	AWDL LinkKind = "awdl"
	// Thunderbolt is a Thunderbolt Bridge network link.
	Thunderbolt LinkKind = "thunderbolt"
	// RDMA is an RDMA-capable direct link.
	RDMA LinkKind = "rdma"
)

// LinkState describes whether a link is usable by the experiment.
type LinkState string

const (
	// Available means that discovery found an address usable by this experiment.
	Available LinkState = "available"
	// Unavailable means that the link was not present or is not configured.
	Unavailable LinkState = "unavailable"
	// Unmeasured means that discovery found a possible link but cannot prove it.
	Unmeasured LinkState = "unmeasured"
)

// Link is one locally discovered direct-path candidate.
type Link struct {
	Kind      LinkKind  `json:"kind"`
	Interface string    `json:"interface,omitempty"`
	Addresses []string  `json:"addresses,omitempty"`
	State     LinkState `json:"state"`
	Reason    string    `json:"reason,omitempty"`
}

// Inventory is the set of direct-link candidates from one host.
type Inventory struct {
	ObservedAt time.Time `json:"observed_at"`
	Links      []Link    `json:"links"`
}

// Discover inventories AWDL and Thunderbolt interfaces on this host.
//
// The experiment has no RDMA data-path backend, so its RDMA result is always
// Unmeasured. An RDMA candidate must not be treated as a usable path until an
// application supplies a [iroh.PacketTransport] implementation for it.
func Discover(ctx context.Context) (Inventory, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return Inventory{}, fmt.Errorf("list interfaces: %w", err)
	}
	thunderbolt := thunderboltInterfaces(ctx)
	links := make([]Link, 0, 3)
	for _, iface := range ifaces {
		kind, ok := interfaceKind(iface.Name, thunderbolt)
		if !ok {
			continue
		}
		link := Link{Kind: kind, Interface: iface.Name, State: Unavailable}
		if iface.Flags&net.FlagUp == 0 {
			link.Reason = "interface is down"
			links = append(links, link)
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			link.Reason = fmt.Sprintf("list interface addresses: %v", err)
			links = append(links, link)
			continue
		}
		for _, addr := range addrs {
			link.Addresses = append(link.Addresses, addr.String())
		}
		if len(link.Addresses) == 0 {
			link.Reason = "interface has no addresses"
		} else {
			link.State = Available
		}
		links = append(links, link)
	}
	for _, missing := range []struct {
		kind   LinkKind
		reason string
	}{
		{AWDL, "no AWDL interface found"},
		{Thunderbolt, "no Thunderbolt Bridge interface found"},
	} {
		if !hasLinkKind(links, missing.kind) {
			links = append(links, Link{Kind: missing.kind, State: Unavailable, Reason: missing.reason})
		}
	}
	links = append(links, Link{
		Kind:   RDMA,
		State:  Unmeasured,
		Reason: "no RDMA PacketTransport backend is configured",
	})
	sort.Slice(links, func(i, j int) bool {
		return links[i].Kind < links[j].Kind
	})
	return Inventory{ObservedAt: time.Now().UTC(), Links: links}, nil
}

func hasLinkKind(links []Link, kind LinkKind) bool {
	return slices.ContainsFunc(links, func(link Link) bool { return link.Kind == kind })
}

func interfaceKind(name string, thunderbolt map[string]bool) (LinkKind, bool) {
	lower := strings.ToLower(name)
	switch {
	case strings.HasPrefix(lower, "awdl"):
		return AWDL, true
	case thunderbolt[name], strings.Contains(lower, "thunderbolt"):
		return Thunderbolt, true
	default:
		return "", false
	}
}

func thunderboltInterfaces(ctx context.Context) map[string]bool {
	interfaces := make(map[string]bool)
	if runtime.GOOS != "darwin" {
		return interfaces
	}
	out, err := exec.CommandContext(ctx, "networksetup", "-listallhardwareports").Output()
	if err != nil {
		return interfaces
	}
	var thunderbolt bool
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "Hardware Port:"):
			thunderbolt = strings.Contains(strings.ToLower(line), "thunderbolt")
		case thunderbolt && strings.HasPrefix(line, "Device:"):
			name := strings.TrimSpace(strings.TrimPrefix(line, "Device:"))
			if name != "" {
				interfaces[name] = true
			}
		}
	}
	return interfaces
}

// Selection is a mutually usable direct-link class and one candidate on each
// endpoint. It is a negotiation decision, not proof that a data path passed
// traffic.
type Selection struct {
	Kind   LinkKind `json:"kind"`
	Local  Link     `json:"local"`
	Remote Link     `json:"remote"`
}

// Renegotiator chooses the best mutually available direct-link class. Its
// preference order is RDMA, Thunderbolt, then AWDL.
type Renegotiator struct {
	current *Selection
}

// Reconcile compares local and remote inventories. It returns changed when
// the selected path class or either selected candidate changed. A nil
// selection means the inventories have no mutually available class.
func (r *Renegotiator) Reconcile(local, remote Inventory) (selection *Selection, changed bool) {
	next := selectLink(local, remote)
	if sameSelection(r.current, next) {
		return cloneSelection(r.current), false
	}
	r.current = cloneSelection(next)
	return cloneSelection(next), true
}

func selectLink(local, remote Inventory) *Selection {
	for _, kind := range []LinkKind{RDMA, Thunderbolt, AWDL} {
		localLink, localOK := availableLink(local.Links, kind)
		remoteLink, remoteOK := availableLink(remote.Links, kind)
		if localOK && remoteOK {
			return &Selection{Kind: kind, Local: localLink, Remote: remoteLink}
		}
	}
	return nil
}

func availableLink(links []Link, kind LinkKind) (Link, bool) {
	for _, link := range links {
		if link.Kind == kind && link.State == Available && len(link.Addresses) != 0 {
			return link, true
		}
	}
	return Link{}, false
}

func sameSelection(a, b *Selection) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Kind == b.Kind && a.Local.Interface == b.Local.Interface &&
		slices.Equal(a.Local.Addresses, b.Local.Addresses) &&
		a.Remote.Interface == b.Remote.Interface &&
		slices.Equal(a.Remote.Addresses, b.Remote.Addresses)
}

func cloneSelection(s *Selection) *Selection {
	if s == nil {
		return nil
	}
	clone := *s
	clone.Local.Addresses = slices.Clone(s.Local.Addresses)
	clone.Remote.Addresses = slices.Clone(s.Remote.Addresses)
	return &clone
}
