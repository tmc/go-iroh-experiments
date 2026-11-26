package timeiroh

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/tmc/go-iroh/gossip"
	"github.com/tmc/go-iroh/key"
	"golang.org/x/mod/sumdb/note"
)

// DefaultInterval is how often a witness publishes an unsolicited
// timestamp when [Witness.Run] is given no interval.
const DefaultInterval = 10 * time.Second

// A Witness answers timestamp requests and cosigns notes with its clock
// reading. One endpoint key serves both roles: timestamps are signed with
// it directly and cosignatures use it as a signed-note key
// ([VerifierKey]). A Witness is safe for concurrent use.
type Witness struct {
	sk       key.SecretKey
	id       key.EndpointID
	clock    func() time.Time
	cosigner *cosigner
}

// NewWitness returns a witness signing with sk and reading clock. A nil
// clock uses [time.Now].
func NewWitness(sk key.SecretKey, clock func() time.Time) *Witness {
	if clock == nil {
		clock = time.Now
	}
	id := sk.Public().EndpointID()
	name := KeyName(id)
	priv := sk.Ed25519()
	pub := id.PublicKey().Bytes()
	return &Witness{
		sk:    sk,
		id:    id,
		clock: clock,
		cosigner: &cosigner{
			name:  name,
			hash:  keyHash(name, append([]byte{CosignatureAlg}, pub[:]...)),
			key:   priv,
			clock: clock,
		},
	}
}

// ID returns the witness endpoint id, which is also its cosignature key.
func (w *Witness) ID() key.EndpointID { return w.id }

// Timestamp returns a signed statement of the witness clock binding nonce.
// Pass the zero nonce for an unsolicited timestamp.
func (w *Witness) Timestamp(nonce [NonceSize]byte) Timestamp {
	return Sign(w.sk, w.clock(), nonce)
}

// Cosign returns the signed note message with the witness cosignature/v1
// signature line appended, carrying the witness clock reading. Signatures
// already on the note, including those of other witnesses, are preserved.
func (w *Witness) Cosign(msg []byte) ([]byte, error) {
	n, err := note.Open(msg, note.VerifierList())
	unverified, ok := errors.AsType[*note.UnverifiedNoteError](err)
	if ok {
		n = unverified.Note
	} else if err != nil {
		return nil, fmt.Errorf("timeiroh: open note: %w", err)
	}
	// note.Sign drops signatures by keys it cannot verify; the witness
	// vouches for the text, not for the other signers, so carry them over.
	n.Sigs = append(n.Sigs, n.UnverifiedSigs...)
	n.UnverifiedSigs = nil
	cosigned, err := note.Sign(n, w.cosigner)
	if err != nil {
		return nil, fmt.Errorf("timeiroh: cosign note: %w", err)
	}
	return cosigned, nil
}

// Run answers timestamp requests on the gossip topic and publishes an
// unsolicited timestamp every interval so passive observers can bound time
// without asking. A non-positive interval uses [DefaultInterval]. Run
// returns when ctx is done or the topic closes; close the topic after
// canceling ctx to release the event stream promptly.
func (w *Witness) Run(ctx context.Context, topic *gossip.Topic, interval time.Duration) error {
	if interval <= 0 {
		interval = DefaultInterval
	}
	events := topicMessages(ctx, topic)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	var zero [NonceSize]byte
	if err := w.publish(ctx, topic, zero); err != nil {
		return err
	}
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			if err := w.publish(ctx, topic, zero); err != nil {
				return err
			}
		case content, ok := <-events:
			if !ok {
				return nil
			}
			kind, payload, ok := openEnvelope(content)
			if !ok || kind != envRequest || len(payload) != NonceSize {
				continue
			}
			var nonce [NonceSize]byte
			copy(nonce[:], payload)
			if err := w.publish(ctx, topic, nonce); err != nil {
				return err
			}
		}
	}
}

// publish broadcasts one timestamp binding nonce.
func (w *Witness) publish(ctx context.Context, topic *gossip.Topic, nonce [NonceSize]byte) error {
	data, err := w.Timestamp(nonce).MarshalBinary()
	if err != nil {
		return err
	}
	if err := topic.Broadcast(ctx, envelope(envTimestamp, data)); err != nil && ctx.Err() == nil {
		return fmt.Errorf("timeiroh: broadcast timestamp: %w", err)
	}
	return nil
}
