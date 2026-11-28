package sumdbiroh

import (
	"bytes"
	"context"
	"errors"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"lukechampine.com/blake3"
)

// TopicID returns the deterministic iroh gossip topic ID for a sumdb log
// identified by its checkpoint origin line (for example, DefaultOrigin).
func TopicID(origin string) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256(append([]byte("sumdbiroh/v1\n"), origin...)))
}

// Announcement is broadcast on the log's gossip topic whenever a mirror
// accepts a new signed checkpoint and derives its manifest root.
type Announcement struct {
	Note     []byte
	Manifest blobs.Hash
	From     key.EndpointID
}

const announceVersion = 0x01

// MarshalBinary encodes the announcement for gossip broadcast.
func (a Announcement) MarshalBinary() ([]byte, error) {
	if len(a.Note) == 0 {
		return nil, ErrNoCheckpoint
	}
	from := a.From.Bytes()
	msg := make([]byte, 0, 1+blobs.HashSize+len(from)+len(a.Note))
	msg = append(msg, announceVersion)
	msg = append(msg, a.Manifest[:]...)
	msg = append(msg, from[:]...)
	return append(msg, a.Note...), nil
}

// UnmarshalBinary decodes a gossip announcement.
func (a *Announcement) UnmarshalBinary(msg []byte) error {
	const headerLen = 1 + blobs.HashSize + 32
	if len(msg) <= headerLen || msg[0] != announceVersion {
		return errors.New("sumdbiroh: malformed announcement")
	}
	a.Manifest = blobs.Hash(msg[1 : 1+blobs.HashSize])
	var rawID [32]byte
	copy(rawID[:], msg[1+blobs.HashSize:headerLen])
	id, err := key.NewEndpointID(rawID)
	if err != nil {
		return errors.New("sumdbiroh: malformed announcement endpoint ID")
	}
	a.From = id
	a.Note = bytes.Clone(msg[headerLen:])
	return nil
}

// Announce broadcasts the mirror's current signed checkpoint and derived
// manifest root on topic, naming from as the announcing endpoint.
func (m *Mirror) Announce(ctx context.Context, topic *gossip.Topic, from key.EndpointID) error {
	status, err := m.Status()
	if err != nil {
		return err
	}
	_, msg, err := m.Head()
	if err != nil {
		return err
	}
	data, err := Announcement{
		Note:     msg,
		Manifest: status.Manifest,
		From:     from,
	}.MarshalBinary()
	if err != nil {
		return err
	}
	return topic.Broadcast(ctx, data)
}
