package timeiroh

import (
	"context"

	"github.com/tmc/go-iroh/gossip"
	"lukechampine.com/blake3"
)

// TopicID derives the gossip topic for a witness service from its name.
// Witnesses, tickers, and clients of one service all join the same topic.
func TopicID(service string) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256([]byte("timeiroh/v1\n" + service)))
}

// Gossip envelope types. A topic message is one type byte followed by the
// payload: a 32-byte nonce request, a marshaled [Timestamp], or a
// marshaled [Segment].
const (
	envRequest   = 0x01
	envTimestamp = 0x02
	envSegment   = 0x03
)

func envelope(kind byte, payload []byte) []byte {
	msg := make([]byte, 1+len(payload))
	msg[0] = kind
	copy(msg[1:], payload)
	return msg
}

// openEnvelope splits a topic message into its type byte and payload. It
// reports ok=false for empty or unknown-type messages, which peers ignore.
func openEnvelope(msg []byte) (kind byte, payload []byte, ok bool) {
	if len(msg) < 2 {
		return 0, nil, false
	}
	switch msg[0] {
	case envRequest, envTimestamp, envSegment:
		return msg[0], msg[1:], true
	}
	return 0, nil, false
}

// topicMessages forwards the application payloads received on topic into a
// channel. The channel closes when the topic closes; the goroutine exits
// with the topic or when ctx is done at the next event.
func topicMessages(ctx context.Context, topic *gossip.Topic) <-chan []byte {
	out := make(chan []byte)
	go func() {
		defer close(out)
		for ev, err := range topic.Events() {
			if err != nil || ev.Kind != gossip.Received {
				continue
			}
			select {
			case out <- ev.Content:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}
