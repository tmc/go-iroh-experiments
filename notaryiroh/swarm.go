package notaryiroh

import (
	"context"
	"errors"
	"fmt"
	"sync"

	"github.com/tmc/go-iroh-experiments/tlogiroh"
	"github.com/tmc/go-iroh/blobs"
	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/iroh"
	"github.com/tmc/go-iroh/netaddr"
	"github.com/tmc/go-iroh/postcard"
	"lukechampine.com/blake3"
)

// SubmitTopicID returns the gossip topic a log's submissions and verdicts
// travel on. Developers broadcast submissions there, notaries answer with
// verdicts, and the log operator appends both.
func SubmitTopicID(origin string) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256([]byte("notaryiroh/submit/v1\n" + origin)))
}

// RevokeTopicID returns the gossip topic a log's revocations are flooded
// on, so an assessor learns of one without waiting for a checkpoint.
func RevokeTopicID(origin string) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256([]byte("notaryiroh/revoke/v1\n" + origin)))
}

// TicketTopicID returns the gossip topic on which peers ask for and offer
// the ticket for one cdhash.
func TicketTopicID(cdhash [32]byte) gossip.TopicID {
	return gossip.TopicID(blake3.Sum256(append([]byte("notaryiroh/ticket/v1\n"), cdhash[:]...)))
}

// Gossip envelope kinds. A topic message is one kind byte followed by the
// payload.
const (
	envRecord      = 0x01 // a postcard announcement carrying a log record
	envTicketQuery = 0x02 // a 32-byte cdhash
	envTicketOffer = 0x03 // an iroh blobs ticket for a notarization ticket blob
)

// An announcement carries a log record on the wire. Blob is an iroh blobs
// ticket for the bytes a submission names, so notaries can fetch them; it
// is routing information, not a logged fact, and the log records only the
// blob hash.
type announcement struct {
	Record []byte
	Blob   string
}

// Announce broadcasts rec on topic. blob is an iroh blobs ticket for the
// submitted bytes, or the empty ticket for records that name none.
func Announce(ctx context.Context, topic *gossip.Topic, rec Record, blob string) error {
	data, err := rec.MarshalBinary()
	if err != nil {
		return err
	}
	payload, err := postcard.Marshal(announcement{Record: data, Blob: blob})
	if err != nil {
		return fmt.Errorf("notaryiroh: encode announcement: %w", err)
	}
	return topic.Broadcast(ctx, envelope(envRecord, payload))
}

// Records yields every valid record announced on topic, with the blobs
// ticket that accompanied it. Malformed messages and records whose
// signature does not verify are dropped.
func Records(ctx context.Context, topic *gossip.Topic) <-chan Announced {
	out := make(chan Announced)
	go func() {
		defer close(out)
		for msg := range topicMessages(ctx, topic) {
			kind, payload, ok := openEnvelope(msg)
			if !ok || kind != envRecord {
				continue
			}
			var a announcement
			if postcard.Unmarshal(payload, &a) != nil {
				continue
			}
			rec, err := ParseRecord(a.Record)
			if err != nil {
				continue
			}
			select {
			case out <- Announced{Record: rec, Blob: a.Blob}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out
}

// An Announced is one record heard on a gossip topic.
type Announced struct {
	Record Record
	Blob   string // iroh blobs ticket for the submitted bytes, "" if none
}

// A TicketService answers ticket queries for the tickets it holds. Peers
// ask on the per-cdhash topic and it replies with an iroh blobs ticket they
// can fetch the notarization ticket from, which is how an assessor finds a
// ticket that was never stapled beside the file.
type TicketService struct {
	store *blobs.MemStore // holds the encoded tickets
	addr  netaddr.EndpointAddr

	mu      sync.Mutex
	tickets map[[32]byte]string // cdhash -> blobs ticket offering it
}

// NewTicketService returns a service holding tickets in store and offering
// them for fetching from addr, which must serve the iroh blobs protocol
// over store.
func NewTicketService(store *blobs.MemStore, addr netaddr.EndpointAddr) *TicketService {
	return &TicketService{store: store, addr: addr, tickets: make(map[[32]byte]string)}
}

// Add stores t and returns the iroh blobs ticket peers fetch it with.
func (s *TicketService) Add(t *Ticket) (string, error) {
	data, err := t.MarshalBinary()
	if err != nil {
		return "", err
	}
	hash, err := s.store.Add(data)
	if err != nil {
		return "", fmt.Errorf("notaryiroh: store ticket: %w", err)
	}
	offer := blobs.NewTicket(s.addr, hash, blobs.Raw).String()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tickets[t.CDHash] = offer
	return offer, nil
}

// Run answers ticket queries on topic until ctx is done or the topic
// closes.
func (s *TicketService) Run(ctx context.Context, topic *gossip.Topic) error {
	for msg := range topicMessages(ctx, topic) {
		kind, payload, ok := openEnvelope(msg)
		if !ok || kind != envTicketQuery || len(payload) != 32 {
			continue
		}
		s.mu.Lock()
		offer := s.tickets[[32]byte(payload)]
		s.mu.Unlock()
		if offer == "" {
			continue
		}
		if err := topic.Broadcast(ctx, envelope(envTicketOffer, []byte(offer))); err != nil && ctx.Err() == nil {
			return fmt.Errorf("notaryiroh: offer ticket: %w", err)
		}
	}
	return ctx.Err()
}

// FetchTicket asks on the per-cdhash gossip topic for a ticket and fetches
// the first one offered, dialing the offering peer with ep. It is what
// assess does when no ticket is stapled beside the file.
func FetchTicket(ctx context.Context, ep *iroh.Endpoint, topic *gossip.Topic, cdhash [32]byte) (*Ticket, error) {
	offers := make(chan blobs.Ticket, 1)
	go func() {
		for msg := range topicMessages(ctx, topic) {
			kind, payload, ok := openEnvelope(msg)
			if !ok || kind != envTicketOffer {
				continue
			}
			offer, err := blobs.ParseTicket(string(payload))
			if err != nil {
				continue
			}
			select {
			case offers <- offer:
			default:
			}
			return
		}
	}()
	if err := topic.Broadcast(ctx, envelope(envTicketQuery, cdhash[:])); err != nil {
		return nil, fmt.Errorf("notaryiroh: ask for ticket: %w", err)
	}
	select {
	case <-ctx.Done():
		return nil, fmt.Errorf("notaryiroh: no ticket offered for %x: %w", cdhash, ctx.Err())
	case offer := <-offers:
		data, err := tlogiroh.DialBlobGetter(ep, offer.Addr())(ctx, offer.Hash())
		if err != nil {
			return nil, fmt.Errorf("notaryiroh: fetch ticket: %w", err)
		}
		var t Ticket
		if err := t.UnmarshalBinary(data); err != nil {
			return nil, err
		}
		if t.CDHash != cdhash {
			return nil, errors.New("notaryiroh: offered ticket is for another cdhash")
		}
		return &t, nil
	}
}

// topicMessages forwards the application payloads received on topic into a
// channel, following the forwarding-goroutine shape of tlogiroh. The
// channel closes when the topic closes; the goroutine exits with the topic
// or when ctx is done at the next event.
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

func envelope(kind byte, payload []byte) []byte {
	msg := make([]byte, 1+len(payload))
	msg[0] = kind
	copy(msg[1:], payload)
	return msg
}

// openEnvelope splits a topic message into its kind byte and payload. It
// reports ok=false for empty or unknown-kind messages, which peers ignore.
func openEnvelope(msg []byte) (kind byte, payload []byte, ok bool) {
	if len(msg) < 2 {
		return 0, nil, false
	}
	switch msg[0] {
	case envRecord, envTicketQuery, envTicketOffer:
		return msg[0], msg[1:], true
	}
	return 0, nil, false
}
