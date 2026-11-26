package sigstoreiroh

import (
	"bytes"
	"context"
	"errors"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
)

// An Announcement is what a mirror broadcasts on the log's gossip topic:
// the signed checkpoint it accepted and the manifest root it derived for
// that tree. Two mirrors of the same tree announce the same root, so a
// mismatch is evidence that one of them is wrong.
type Announcement struct {
	Note     []byte
	Manifest blobs.Hash
}

// announceVersion is the type byte of a gossip announcement.
const announceVersion = 0x01

// MarshalBinary encodes the announcement for the gossip topic.
func (a Announcement) MarshalBinary() ([]byte, error) {
	if len(a.Note) == 0 {
		return nil, tlogiroh.ErrNoCheckpoint
	}
	msg := make([]byte, 0, 1+blobs.HashSize+len(a.Note))
	msg = append(msg, announceVersion)
	msg = append(msg, a.Manifest[:]...)
	return append(msg, a.Note...), nil
}

// UnmarshalBinary decodes a gossip announcement.
func (a *Announcement) UnmarshalBinary(msg []byte) error {
	if len(msg) < 2+blobs.HashSize || msg[0] != announceVersion {
		return errors.New("sigstoreiroh: malformed announcement")
	}
	a.Manifest = blobs.Hash(msg[1 : 1+blobs.HashSize])
	a.Note = bytes.Clone(msg[1+blobs.HashSize:])
	return nil
}

// Announce broadcasts the head and its manifest root on the log's gossip
// topic.
func (m *Mirror) Announce(ctx context.Context, topic *gossip.Topic) error {
	status, err := m.Status()
	if err != nil {
		return err
	}
	_, msg, err := m.Head()
	if err != nil {
		return err
	}
	data, err := Announcement{Note: msg, Manifest: status.Manifest}.MarshalBinary()
	if err != nil {
		return err
	}
	return topic.Broadcast(ctx, data)
}
