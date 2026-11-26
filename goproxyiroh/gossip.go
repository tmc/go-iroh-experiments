package goproxyiroh

import (
	"context"
	"fmt"

	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/docs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/postcard"
	"golang.org/x/mod/module"
	"lukechampine.com/blake3"
)

// TopicID returns the gossip topic a swarm announces on. All gateways
// sharing an index namespace join the same topic.
func TopicID(ns docs.NamespaceID) gossip.TopicID {
	id := ns.Bytes()
	return gossip.TopicID(blake3.Sum256(append([]byte("goproxyiroh/v1\n"), id[:]...)))
}

// Gossip message kinds. A message is one kind byte followed by a
// postcard-encoded payload.
const kindPublished = 0x01

// A Published message announces that a module version is available in the
// swarm. It is a latency hint: doc sync carries the authoritative index, so
// a gateway that misses a message loses nothing but time.
type Published struct {
	Module  string
	Version string
	Bundle  [blobs.HashSize]byte
	From    [32]byte // endpoint that holds the bundle's blobs
}

// marshalPublished encodes p as a gossip message.
func marshalPublished(p Published) ([]byte, error) {
	payload, err := postcard.Marshal(p)
	if err != nil {
		return nil, fmt.Errorf("goproxyiroh: encode published: %w", err)
	}
	return append([]byte{kindPublished}, payload...), nil
}

// unmarshalPublished decodes a gossip message. It reports ok=false for
// empty messages and for kinds a later version of the protocol may add,
// which peers ignore.
func unmarshalPublished(msg []byte) (p Published, ok bool) {
	if len(msg) < 2 || msg[0] != kindPublished {
		return Published{}, false
	}
	if err := postcard.Unmarshal(msg[1:], &p); err != nil {
		return Published{}, false
	}
	return p, true
}

// Announce broadcasts on topic that mv is published as bundle, naming from
// as an endpoint that holds the bundle's blobs.
func Announce(ctx context.Context, topic *gossip.Topic, from key.EndpointID, mv module.Version, bundle blobs.Hash) error {
	msg, err := marshalPublished(Published{
		Module:  mv.Path,
		Version: mv.Version,
		Bundle:  bundle,
		From:    from.Bytes(),
	})
	if err != nil {
		return err
	}
	if err := topic.Broadcast(ctx, msg); err != nil {
		return fmt.Errorf("goproxyiroh: announce %s: %w", mv, err)
	}
	return nil
}
