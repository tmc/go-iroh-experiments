package irciroh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/tmc/go-iroh/key"
	"github.com/tmc/go-iroh/postcard"
	"lukechampine.com/blake3"
)

// MaxEnvelopeSize is the largest encoded envelope sent or accepted.
const MaxEnvelopeSize = 16384

const (
	// wireVersion is the v1 envelope format version.
	wireVersion = 1
	// wireVersion2 is the v2 envelope format version with structured metadata,
	// threading, profiles, attachments, and multiline text.
	wireVersion2 = 2
)

// maxClockSkew is how far a live envelope's timestamp may be from local
// time, ahead or behind, before it is dropped. Behind is also how old an
// envelope may be and still be taken as something said now; recall,
// which is explicitly about the past, has its own bound. See
// [seqSet.accept].
const maxClockSkew = 5 * time.Minute

// Kind classifies an envelope or sealed note on the wire.
type Kind uint8

const (
	KindJoin    Kind = 1
	KindPart    Kind = 2
	KindPing    Kind = 3
	KindMessage Kind = 4
	KindNotice  Kind = 5
	KindTopic   Kind = 6
	KindNick    Kind = 7
	KindMode    Kind = 8
	KindRank    Kind = 9
	KindEdit    Kind = 10
	KindDelete  Kind = 11
	KindReact   Kind = 12
	KindUnreact Kind = 13
	KindLabel   Kind = 14
	KindTask    Kind = 15
	KindRevoke  Kind = 16
)

// Internal aliases kept for existing package code and tests.
type kind = Kind

const (
	kindJoin    = KindJoin
	kindPart    = KindPart
	kindPing    = KindPing
	kindMessage = KindMessage
	kindNotice  = KindNotice
	kindTopic   = KindTopic
	kindNick    = KindNick
	kindMode    = KindMode
	kindRank    = KindRank
)

// KV is one structured metadata key-value pair on a v2 envelope or v3 sealed note.
type KV struct {
	Key   string
	Value string
}

// BlobRef references a content-addressed blob attached to a message.
// On sealed channels, Key carries the per-blob AEAD key inside the MLS note.
type BlobRef struct {
	Hash      [32]byte
	Size      uint64
	Name      string
	MediaType string
	Key       [32]byte
	Providers []string
}

var (
	errVersion   = errors.New("unsupported envelope version")
	errSignature = errors.New("envelope signature does not verify")
)

// Errors for a line a node refuses to send. Every call that sends a nick
// or text - [Channel.Say], [Channel.Notice], [Channel.SetTopic],
// [Channel.Part], [Channel.SendV2], [Node.SetNick], [Node.SendPrivate] -
// returns an error wrapping one of these rather than send what every peer
// would drop, so that a caller can tell input to fix from a network to retry.
var (
	// ErrControl reports a control character, or a space in a nick or profile.
	// In v1 envelopes, text may hold tab, IRC's formatting codes and CTCP's
	// \x01; CR, LF, NUL and the other control characters are refused.
	// In v2 envelopes and v3 sealed notes, LF (\n) is also permitted in text.
	ErrControl = errors.New("control character")
	// ErrTooLarge reports a line whose encoding exceeds
	// [MaxEnvelopeSize].
	ErrTooLarge = errors.New("envelope exceeds the size limit")
)

// Envelope is one signed irciroh message. The channel name is not carried:
// the gossip topic already identifies it. The topic is bound into the
// signature instead - see [Envelope.signed] - so that an envelope proves
// where it was said as well as who said it.
type Envelope struct {
	Version     uint8
	Kind        uint8
	Sender      [32]byte
	Seq         uint64
	Time        int64
	Nick        string
	Profile     string
	ThreadRoot  [32]byte
	ReplyTo     [32]byte
	Text        string
	Meta        []KV
	Attachments []BlobRef
	Sig         [64]byte
}

type envelope = Envelope

// envelopeV1 is the exact postcard wire layout for wireVersion (v1).
type envelopeV1 struct {
	Version uint8
	Kind    uint8
	Sender  [32]byte
	Seq     uint64
	Time    int64
	Nick    string
	Text    string
	Sig     [64]byte
}

// envelopeV2 is the exact postcard wire layout for wireVersion2 (v2).
type envelopeV2 struct {
	Version     uint8
	Kind        uint8
	Sender      [32]byte
	Seq         uint64
	Time        int64
	Nick        string
	Profile     string
	ThreadRoot  [32]byte
	ReplyTo     [32]byte
	Text        string
	Meta        []KV
	Attachments []BlobRef
	Sig         [64]byte
}

// MsgID computes the deterministic 32-byte message identifier for an envelope
// or sealed note: blake3("irciroh/msgid/v2" || domain || sender || uint64_be(seq)).
func MsgID(domain [32]byte, sender [32]byte, seq uint64) [32]byte {
	var buf [16 + 32 + 32 + 8]byte
	copy(buf[0:16], "irciroh/msgid/v2")
	copy(buf[16:48], domain[:])
	copy(buf[48:80], sender[:])
	binary.BigEndian.PutUint64(buf[80:88], seq)
	return blake3.Sum256(buf[:])
}

// MsgID returns the deterministic 32-byte message identifier for e on domain.
func (e Envelope) MsgID(domain [32]byte) [32]byte {
	return MsgID(domain, e.Sender, e.Seq)
}

// needsV2 reports whether e uses any v2-only fields, kinds, or multiline text.
func (e Envelope) needsV2() bool {
	return e.Kind > uint8(KindRank) ||
		e.Profile != "" ||
		e.ThreadRoot != [32]byte{} ||
		e.ReplyTo != [32]byte{} ||
		len(e.Meta) > 0 ||
		len(e.Attachments) > 0 ||
		strings.ContainsRune(e.Text, '\n')
}

func (e Envelope) marshalWire() ([]byte, error) {
	v := e.Version
	if v == 0 {
		if e.needsV2() {
			v = wireVersion2
		} else {
			v = wireVersion
		}
	}
	if v == wireVersion2 {
		return postcard.Marshal(envelopeV2{
			Version:     v,
			Kind:        e.Kind,
			Sender:      e.Sender,
			Seq:         e.Seq,
			Time:        e.Time,
			Nick:        e.Nick,
			Profile:     e.Profile,
			ThreadRoot:  e.ThreadRoot,
			ReplyTo:     e.ReplyTo,
			Text:        e.Text,
			Meta:        e.Meta,
			Attachments: e.Attachments,
			Sig:         e.Sig,
		})
	}
	return postcard.Marshal(envelopeV1{
		Version: v,
		Kind:    e.Kind,
		Sender:  e.Sender,
		Seq:     e.Seq,
		Time:    e.Time,
		Nick:    e.Nick,
		Text:    e.Text,
		Sig:     e.Sig,
	})
}

// signed returns the bytes covered by Sig. Sig is the final field and
// encodes as 64 raw bytes, so the signed prefix is the encoding of the
// whole envelope without its last 64 bytes.
//
// The domain goes in front of that prefix, and is the gossip topic the
// envelope is said on - or [dmDomain] for a direct message. Without it a
// signature proves only who spoke, and anybody holding the bytes could
// present a line said in one channel as a line said in another: the
// envelope names no channel, so nothing in it would disagree. Binding
// the topic makes that a signature that does not verify. It is fixed
// width, so no length prefix is needed to keep the encoding unambiguous.
func (e Envelope) signed(domain [32]byte) ([]byte, error) {
	b, err := e.marshalWire()
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	msg := make([]byte, 0, len(domain)+len(b)-len(e.Sig))
	msg = append(msg, domain[:]...)
	return append(msg, b[:len(b)-len(e.Sig)]...), nil
}

// encode returns the wire form of e.
func (e Envelope) encode() ([]byte, error) {
	b, err := e.marshalWire()
	if err != nil {
		return nil, fmt.Errorf("encode envelope: %w", err)
	}
	if len(b) > MaxEnvelopeSize {
		return nil, fmt.Errorf("encode envelope: %d bytes: %w", len(b), ErrTooLarge)
	}
	return b, nil
}

// sender returns the endpoint identity that signed e. It is valid only for
// an envelope returned by decode, which checks the key.
func (e Envelope) sender() key.EndpointID {
	return key.UncheckedEndpointID(e.Sender)
}

// at returns the sender's clock reading.
func (e Envelope) at() time.Time { return time.UnixMilli(e.Time) }

// fresh reports whether e's timestamp is no further ahead of now than the
// accepted skew.
func (e Envelope) fresh(now time.Time) bool {
	return !e.at().After(now.Add(maxClockSkew))
}

// checkNick reports whether nick may be sent: it holds no control
// character and no space. A nick is shown beside everything its sender
// says, and nothing in it has a use there that a formatting code or a
// line break would not abuse.
func checkNick(nick string) error {
	for _, r := range nick {
		if r == ' ' || control(r) {
			return fmt.Errorf("nick %q contains %U: %w", nick, r, ErrControl)
		}
	}
	return nil
}

// checkProfile reports whether profile is a valid optional profile identifier:
// empty, or up to 64 bytes with no spaces or control characters.
func checkProfile(profile string) error {
	if len(profile) > 64 {
		return fmt.Errorf("profile %q too long: %w", profile, ErrControl)
	}
	for _, r := range profile {
		if r == ' ' || control(r) {
			return fmt.Errorf("profile %q contains %U: %w", profile, r, ErrControl)
		}
	}
	return nil
}

// checkText reports whether text may be sent as a v1 message, a topic or
// any other v1 envelope's body. It may carry tab, CTCP's delimiter and
// IRC's formatting codes, which are what a client puts in a line on
// purpose, and no other control character: not CR, LF or NUL, which
// would end or split a line in whatever renders it next, and not DEL or
// a C1 control.
func checkText(text string) error {
	for _, r := range text {
		switch r {
		case '\t', 0x01, 0x02, 0x03, 0x0f, 0x16, 0x1d, 0x1e, 0x1f:
			continue
		}
		if control(r) {
			return fmt.Errorf("text contains %U: %w", r, ErrControl)
		}
	}
	return nil
}

// checkTextV2 reports whether text may be sent in a v2 envelope or v3 sealed
// note. It permits LF (\n) in addition to what [checkText] permits, while still
// rejecting CR, NUL, other C0 controls, DEL, and C1 controls.
func checkTextV2(text string) error {
	for _, r := range text {
		switch r {
		case '\n', '\t', 0x01, 0x02, 0x03, 0x0f, 0x16, 0x1d, 0x1e, 0x1f:
			continue
		}
		if control(r) {
			return fmt.Errorf("text contains %U: %w", r, ErrControl)
		}
	}
	return nil
}

// control reports whether r is a C0 control, DEL, or a C1 control.
func control(r rune) bool { return r < 0x20 || 0x7f <= r && r < 0xa0 }

// checkLine checks the nick and text a v1 envelope or v2 sealed note
// carries. See [checkNick] and [checkText].
func checkLine(nick, text string) error {
	if err := checkNick(nick); err != nil {
		return err
	}
	return checkText(text)
}

// checkLineV2 checks the nick, profile, and text a v2 envelope or v3 sealed
// note carries.
func checkLineV2(nick, profile, text string) error {
	if err := checkNick(nick); err != nil {
		return err
	}
	if err := checkProfile(profile); err != nil {
		return err
	}
	return checkTextV2(text)
}

// sign returns a signed v1 envelope of the given kind.
func sign(sk key.SecretKey, domain [32]byte, k kind, seq uint64, nick, text string) (Envelope, error) {
	if err := checkLine(nick, text); err != nil {
		return Envelope{}, fmt.Errorf("sign envelope: %w", err)
	}
	e := Envelope{
		Version: wireVersion,
		Kind:    uint8(k),
		Sender:  sk.Public().Bytes(),
		Seq:     seq,
		Time:    time.Now().UnixMilli(),
		Nick:    nick,
		Text:    text,
	}
	msg, err := e.signed(domain)
	if err != nil {
		return Envelope{}, err
	}
	e.Sig = sk.Sign(msg).Bytes()
	if _, err := e.encode(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// signV2 returns a signed envelope carrying optional v2 fields. It emits
// wireVersion (v1) when no v2 fields, v2 kinds, or newlines are used, and
// wireVersion2 (v2) otherwise.
func signV2(sk key.SecretKey, domain [32]byte, e Envelope) (Envelope, error) {
	e.Sender = sk.Public().Bytes()
	if e.Time == 0 {
		e.Time = time.Now().UnixMilli()
	}
	if e.needsV2() {
		e.Version = wireVersion2
		if err := checkLineV2(e.Nick, e.Profile, e.Text); err != nil {
			return Envelope{}, fmt.Errorf("sign envelope: %w", err)
		}
	} else {
		e.Version = wireVersion
		if err := checkLine(e.Nick, e.Text); err != nil {
			return Envelope{}, fmt.Errorf("sign envelope: %w", err)
		}
	}
	msg, err := e.signed(domain)
	if err != nil {
		return Envelope{}, err
	}
	e.Sig = sk.Sign(msg).Bytes()
	if _, err := e.encode(); err != nil {
		return Envelope{}, err
	}
	return e, nil
}

// decode parses b and verifies its signature against domain, which is
// the topic the envelope is claimed to have been said on, and refuses an
// envelope whose nick or text would not be sent. Sequence and clock checks
// need per-sender state and are left to the caller.
func decode(b []byte, domain [32]byte) (Envelope, error) {
	if len(b) > MaxEnvelopeSize {
		return Envelope{}, fmt.Errorf("decode envelope: %d bytes: %w", len(b), ErrTooLarge)
	}
	if len(b) == 0 {
		return Envelope{}, errors.New("decode envelope: empty")
	}
	var e Envelope
	switch b[0] {
	case wireVersion:
		var v1 envelopeV1
		if err := postcard.Unmarshal(b, &v1); err != nil {
			return Envelope{}, fmt.Errorf("decode envelope: %w", err)
		}
		e = Envelope{
			Version: v1.Version,
			Kind:    v1.Kind,
			Sender:  v1.Sender,
			Seq:     v1.Seq,
			Time:    v1.Time,
			Nick:    v1.Nick,
			Text:    v1.Text,
			Sig:     v1.Sig,
		}
	case wireVersion2:
		var v2 envelopeV2
		if err := postcard.Unmarshal(b, &v2); err != nil {
			return Envelope{}, fmt.Errorf("decode envelope: %w", err)
		}
		e = Envelope{
			Version:     v2.Version,
			Kind:        v2.Kind,
			Sender:      v2.Sender,
			Seq:         v2.Seq,
			Time:        v2.Time,
			Nick:        v2.Nick,
			Profile:     v2.Profile,
			ThreadRoot:  v2.ThreadRoot,
			ReplyTo:     v2.ReplyTo,
			Text:        v2.Text,
			Meta:        v2.Meta,
			Attachments: v2.Attachments,
			Sig:         v2.Sig,
		}
	default:
		return Envelope{}, fmt.Errorf("decode envelope: version %d: %w", b[0], errVersion)
	}
	pub, err := key.NewPublicKey(e.Sender)
	if err != nil {
		return Envelope{}, fmt.Errorf("decode envelope: sender: %w", err)
	}
	msg, err := e.signed(domain)
	if err != nil {
		return Envelope{}, err
	}
	if err := pub.Verify(msg, key.NewSignature(e.Sig)); err != nil {
		return Envelope{}, fmt.Errorf("decode envelope: %w", errSignature)
	}
	if e.Version == wireVersion2 {
		if err := checkLineV2(e.Nick, e.Profile, e.Text); err != nil {
			return Envelope{}, fmt.Errorf("decode envelope: %w", err)
		}
	} else {
		if err := checkLine(e.Nick, e.Text); err != nil {
			return Envelope{}, fmt.Errorf("decode envelope: %w", err)
		}
	}
	return e, nil
}

// replayWindow is how far below a sender's highest sequence number an
// envelope may arrive and still be accepted, if it has not been already.
// Gossip does not promise order - a lazy-push repair or a change in the
// tree can deliver a sender's earlier envelope after a later one - and a
// rule that took only increasing numbers dropped the earlier one without
// a word. The window is counted in the sender's numbers rather than in
// this channel's traffic, because a node numbers everything it sends
// from one counter. It is the width of [seqWindow.seen].
const replayWindow = 64

// seqIdle is how long a sender's window is kept after its last accepted
// envelope. Once it has passed, everything the window accepted is older
// than [maxClockSkew] - an envelope is accepted at most that far ahead
// of local time - so the clock refuses a replay of it without the
// window's help, and forgetting the window lets nothing back in.
const seqIdle = 2 * maxClockSkew

// seqSet tracks the sequence numbers accepted from each sender on one
// topic or one connection.
type seqSet map[key.EndpointID]*seqWindow

// A seqWindow is one sender's accepted sequence numbers: the highest, the
// [replayWindow] numbers below it as a bitmap, and when the last was
// accepted.
type seqWindow struct {
	top  uint64
	seen uint64 // bit i is top-i
	last time.Time
}

// accept reports whether an envelope from from is acceptable at local time
// now, and records its sequence number when it is. It rejects an envelope
// whose clock is more than [maxClockSkew] from now in either direction, a
// sequence number already accepted, and one too far below the highest to
// tell whether it was.
//
// The clock bound behind now is what stands between a stale envelope and
// a receiver that has never heard its sender: a member that joins has no
// windows, and without the bound anybody holding an old envelope could
// present it as said just now.
func (s seqSet) accept(from key.EndpointID, e Envelope, now time.Time) bool {
	if !e.fresh(now) || e.at().Before(now.Add(-maxClockSkew)) {
		return false
	}
	w := s[from]
	switch {
	case w == nil:
		s[from] = &seqWindow{top: e.Seq, seen: 1, last: now}
		return true
	case e.Seq > w.top:
		if d := e.Seq - w.top; d < replayWindow {
			w.seen = w.seen<<d | 1
		} else {
			w.seen = 1
		}
		w.top = e.Seq
	case w.top-e.Seq >= replayWindow:
		return false
	default:
		bit := uint64(1) << (w.top - e.Seq)
		if w.seen&bit != 0 {
			return false
		}
		w.seen |= bit
	}
	w.last = now
	return true
}

// prune forgets senders not accepted from for [seqIdle].
func (s seqSet) prune(now time.Time) {
	for id, w := range s {
		if now.Sub(w.last) > seqIdle {
			delete(s, id)
		}
	}
}
