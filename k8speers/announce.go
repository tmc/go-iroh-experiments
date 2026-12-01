package k8speers

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/netaddr"
)

const announceType = "k8speers/1"

// announcement is the gossip message a process broadcasts about itself. It is
// signed by the key whose endpoint ID it names, so no member can list another.
type announcement struct {
	Type  string        `json:"type"`
	Topic string        `json:"topic"`
	ID    string        `json:"id"`
	Addrs []string      `json:"addrs,omitempty"`
	At    int64         `json:"at"`
	Leave bool          `json:"leave,omitempty"` // the sender is shutting down
	Sig   key.Signature `json:"sig"`
}

// newLeave returns the announcement a process broadcasts as it shuts down.
func newLeave(topic string, sk key.SecretKey, now time.Time) announcement {
	a := announcement{
		Type:  announceType,
		Topic: topic,
		ID:    sk.Public().EndpointID().String(),
		At:    now.UnixNano(),
		Leave: true,
	}
	a.Sig = sk.Sign(a.signed())
	return a
}

func newAnnouncement(topic string, sk key.SecretKey, addr netaddr.EndpointAddr, now time.Time) announcement {
	a := announcement{
		Type:  announceType,
		Topic: topic,
		ID:    sk.Public().EndpointID().String(),
		At:    now.UnixNano(),
	}
	for _, t := range addr.Addrs() {
		a.Addrs = append(a.Addrs, t.String())
	}
	a.Sig = sk.Sign(a.signed())
	return a
}

// signed returns the bytes the signature covers.
func (a announcement) signed() []byte {
	var b strings.Builder
	for _, s := range []string{a.Type, a.Topic, a.ID, strings.Join(a.Addrs, ","), strconv.FormatInt(a.At, 10), strconv.FormatBool(a.Leave)} {
		b.WriteString(s)
		b.WriteByte(0)
	}
	return []byte(b.String())
}

func (a announcement) marshal() ([]byte, error) {
	return json.Marshal(a)
}

func parseAnnouncement(b []byte) (announcement, error) {
	var a announcement
	if err := json.Unmarshal(b, &a); err != nil {
		return announcement{}, fmt.Errorf("decode announcement: %w", err)
	}
	if a.Type != announceType {
		return announcement{}, errors.New("not an announcement")
	}
	return a, nil
}

// verify checks a against topic and its signature and returns the announced
// member.
func (a announcement) verify(topic string) (key.EndpointID, netaddr.EndpointAddr, error) {
	if a.Topic != topic {
		return key.EndpointID{}, netaddr.EndpointAddr{}, errors.New("announcement for another topic")
	}
	id, err := key.ParseEndpointID(a.ID)
	if err != nil {
		return key.EndpointID{}, netaddr.EndpointAddr{}, fmt.Errorf("announcement id: %w", err)
	}
	if err := id.PublicKey().Verify(a.signed(), a.Sig); err != nil {
		return key.EndpointID{}, netaddr.EndpointAddr{}, fmt.Errorf("announcement signature: %w", err)
	}
	addr := netaddr.NewEndpointAddr(id)
	for _, s := range a.Addrs {
		t, err := netaddr.ParseTransportAddr(s)
		if err != nil {
			return key.EndpointID{}, netaddr.EndpointAddr{}, fmt.Errorf("announcement addr: %w", err)
		}
		if _, ok := t.(netaddr.RelayAddr); ok {
			continue // relays are off; never list a relay path
		}
		addr = addr.WithAddrs(t)
	}
	return id, addr, nil
}
